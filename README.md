# clamlite

A fast, low-memory, memory-safe virus-scanning daemon that runs the official
ClamAV signatures (plus optional YARA rules and threat-intel hash feeds) and
speaks both the `clamd` socket protocol (`clamdscan`, `clamdscan --fdpass`,
milters, mail gateways) and a built-in **HTTP/1.1 REST API** for scanning
uploaded files.

Signatures are compiled into a single memory-mapped database (`.cldb` v6).
The daemon stays at ~7–9 MB RSS (<1 MB anonymous RAM) compared to ~1 GB for
`clamd`. Switching to a new signature database takes milliseconds with zero
memory doubling and zero scan pause.

## Measured against clamd 1.5.4 (same host, same official signatures)

| Metric | clamd 1.5.4 | clamlite (baseline) | clamlite (v6) |
|---|---:|---:|---:|
| Startup / DB open | 10,945 ms | ~1–2 ms | **5.9 ms** (DB open 0.2 ms) |
| Resident memory, idle | ~992 MB (979 MB anon) | ~6 MB | **7–9 MB (~0.6 MB anon)** |
| 10.9 MiB Linux binary (`clambc`), fresh | 698.7 ms | 526.8 ms | **147.3 ms** (**4.7× faster**) |
| 11.0 MiB Linux binary (`sigtool`), fresh | 706.5 ms | ~520 ms | **145.1 ms** (**4.9× faster**) |
| 4.3 MiB Linux binary (`git`), fresh | 307.8 ms | – | **61.9 ms** (**5.0× faster**) |
| Repeat scan (`clambc`), cached | 36.7 ms | no cache | **10.8 ms** (**3.4× faster**) |
| 1,505 clean system files (72.8 MiB: ELF/HTML/TXT/PDF/PNG/Py/tar.gz) | – | – | **1.12 s (65.0 MiB/s, 0.74 ms/file, 0 FPs)** |
| Apache Tika 367 real Office docs (56.9 MiB: `.doc`/`.docx`/`.xls`/`.xlsx`/`.ppt`/`.msg`) | 122.7 s (2 timeouts) | – | **2.51 s (22.7 MiB/s, 0 FPs, 49× faster)** |
| CPython 65 real `.eml` emails + ClamAV 56 `other+htmlnorm` files | 2.35 s | – | **0.13 s (18× faster, 100% agreement)** |
| Differential parity (1,334 real-sig samples vs `clamd 1.5.4`) | 1,257 confirmed | – | **1,257 / 1,257 (100.00%)** in 0.26 s |
| Official signatures loaded | 100% | 99.93% (2,620 skipped) | **99.9998%** (only 8 body/LDB rules skipped out of 3.63M) |
| Compile time / peak RAM (`VmHWM`) | – | 32.6 s / 1.31 GB | **18.1 s / 573 MB** |
| Concurrent soak (HTTP + clamd + 5 live reloads) | – | – | **27,066 scans in 12.0 s (2,249 req/s, 0 errors)** |

## What it does and doesn't do

Supported:

- **Hashes:** file hashes (`.hdb`, `.hsb`), PE section hashes (`.mdb`, `.msb`), allow-lists (`.fp`, `.sfp`), single-pass chunked multi-hash computation, plus flat threat-intel hash feeds (`.sha256`, `.md5`, `.sha1`, MalwareBazaar `.csv`)
- **Body & logical signatures:** `.ndb` and `.ldb` including wildcards, ranges, multi-byte negated alternatives (`!(536574)`), `i`/`w`/`a`/`f` modifiers (with UTF-16LE wide fullword boundary checking), EP/section/EOF offsets across PE, ELF (with section headers), and Mach-O (32/64/Fat), PE `VI:` VersionInfo matching, exact count & `,M` distinct-subsignature expressions, byte-compare subsignatures (`0(>>26#ib2#>512)`), `HandlerType`, `FileSize`/`EntryPoint`/`NumberOfSections`/`Container` conditions, 2-byte anchor fallback, and unanchorable fallback LDBs
- **PCRE subsignatures:** 1,201 official PCRE rules (99.6% of ClamAV's PCREs) — fast linear-time ReDoS-safe `regex::bytes` by default, with automatic backtrack-bounded (`100,000` steps) `fancy-regex` fallback for backreferences (`\1`, `(?P=name)`) and lookarounds
- **Perceptual image hashing & PE icons:**
  - `fuzzy_img#` 64-bit DCT perceptual hashing across PNG, JPEG, GIF, BMP, TIFF, and WebP (bit-for-bit parity with `sigtool --fuzzy-img`), including base64 `data:image/...;base64,...` images embedded inside HTML/CSS
  - PE `.rsrc` `RT_ICON` extraction & `.idb` icon signature matching (`IconGroup1` / `IconGroup2`, 222 official icon rules)
- **Additional signature sources:**
  - `--include-pua` to opt into ClamAV's `.hdu`/`.hsu`/`.ndu`/`.ldu`/`.mdu`/`.msu` PUA rules (+14,681 sigs)
  - YARA rule compiler frontend (`.yar`/`.yara` with ASCII/wide/nocase/fullword/hex/regex strings, boolean/count conditions, `filesize`)
  - Threat-intel hash feed importer (`.sha256`/`.md5`/`.sha1`/`.csv` such as MalwareBazaar & Abuse.ch)
- **Format unpacking & recursion:**
  - Archives: ZIP (with OOXML docx/xlsx/pptx detection), gzip, bzip2, xz/LZMA, tar
  - Office: OLE2 / CFBF compound files + MS-OVBA RLE VBA macro source decompression (including `vbaProject.bin` inside OOXML)
  - Email: MIME (`multipart/*`, base64, quoted-printable, uuencode, nested `message/rfc822`)
  - PDF: stream extraction with `/FlateDecode`, `/ASCIIHexDecode`, `/ASCII85Decode`, `/LZWDecode` (including chained filter arrays)
  - HTML entity decoding + whitespace/case normalization + raw HTML/text dual-pass
- **Daemon, clamd protocol & HTTP/1.1 REST API:**
  - `clamd` socket/TCP: `PING`, `VERSION`, `VERSIONCOMMANDS`, `INSTREAM`, `FILDES` (`SCM_RIGHTS` for `clamdscan --fdpass`), `SCAN`, `CONTSCAN`, parallel `MULTISCAN`, true multi-hit `ALLMATCHSCAN`, `RELOAD`, `SHUTDOWN`, `STATS`, `IDSESSION`/`END`
  - Built-in HTTP/1.1 API (`--http 127.0.0.1:8080 [--api-key KEY]`): `POST /scan[?allmatch=1]` (raw binary, `multipart/form-data`, `Transfer-Encoding: chunked`, `Expect: 100-continue`), `GET /health`, `GET /stats`, `POST /reload`
  - Live `SIGHUP` & `POST /reload` zero-downtime DB swap, `clamd.conf`-compatible `--config` file, heuristic alerts (`--alert-encrypted`, `--alert-exceeds-max`), and hardened `systemd/clamlite.service`
- **Result cache:** 16-shard concurrent cache keyed by `(db_generation, allmatch, size, BLAKE3)` (automatically cleared on DB reload)

Not supported:

- **Bytecode signatures:** `bytecode.cvd`
- **Executable packers (UPX, etc.), RAR/7z/CAB**
- **Phishing URL/cert databases (`.pdb`, `.wdb`, `.crb`, `.cdb`)** and 5 PCRE2-only rules using `\K`/verbs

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
