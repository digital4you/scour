# clamlite

A fast, low-memory, memory-safe virus-scanning daemon that runs the official
ClamAV signatures and speaks the `clamd` socket protocol, so existing `clamd`
clients (`clamdscan`, `clamdscan --fdpass`, milters, mail gateways) keep working.

The signatures are compiled into a single memory-mapped database (`.cldb` v5).
The daemon stays at ~7 MB RSS (~0.3 MB anonymous RAM) compared to ~1 GB for
`clamd`. Switching to a new signature database takes milliseconds with zero
memory doubling and zero scan pause.

## Measured against clamd 1.5.4 (same host, same official signatures)

| Metric | clamd 1.5.4 | clamlite (baseline) | clamlite (current) |
|---|---:|---:|---:|
| Startup / DB open | 10,945 ms | ~1–2 ms | **5.9 ms** (DB open 0.1 ms) |
| Resident memory, idle | ~992 MB (979 MB anon) | ~6 MB | **7.0 MB (0.28 MB anon)** |
| 10.9 MiB Linux binary (`clambc`), fresh | 698.7 ms | 526.8 ms | **147.3 ms** (**4.7× faster**) |
| 11.0 MiB Linux binary (`sigtool`), fresh | 706.5 ms | ~520 ms | **145.1 ms** (**4.9× faster**) |
| 4.3 MiB Linux binary (`git`), fresh | 307.8 ms | – | **61.9 ms** (**5.0× faster**) |
| Repeat scan (`clambc`), cached | 36.7 ms | no cache | **10.8 ms** (**3.4× faster**) |
| 10 Linux binaries (27.3 MiB), parallel CLI | – | 1,050 ms (9 files) | **202 ms (135 MiB/s)** |
| Official signatures loaded | 100% | 99.93% (2,620 skipped) | **99.990% (360 skipped)** |
| Compile time / peak RAM | – | 32.6 s / 1.31 GB | **18.1 s / 735 MB** |
| EICAR across 10 formats (raw/gz/bz2/xz/tar/zip/nested/MIME/PDF/OLE2) | – | 4/10 | **10/10** |
| False positives on 200 clean HTML/PDF docs + 10 binaries | – | – | **0** |

## What it does and doesn't do

Supported:

- **Hashes:** file hashes (`.hdb`, `.hsb`), PE section hashes (`.mdb`, `.msb`), allow-lists (`.fp`, `.sfp`), single-pass chunked multi-hash computation
- **Body & logical signatures:** `.ndb` and `.ldb` including wildcards, ranges, alternatives, `i`/`w`/`a`/`f` modifiers (with UTF-16LE wide fullword boundary checking), EP/section/EOF offsets across PE, ELF (with section headers), and Mach-O (32/64/Fat), exact count & `,M` distinct-subsignature expressions, 2-byte anchor fallback, and `FileSize`/`EntryPoint`/`NumberOfSections`/`Container` conditions
- **PCRE subsignatures:** 1,140 official PCRE rules (including offset-prefixed PCREs) compiled lazily with Rust's linear-time ReDoS-safe `regex::bytes` engine
- **Format unpacking & recursion:**
  - Archives: ZIP (with OOXML docx/xlsx/pptx detection), gzip, bzip2, xz/LZMA, tar
  - Office: OLE2 / CFBF compound files + MS-OVBA RLE VBA macro source decompression (including `vbaProject.bin` inside OOXML)
  - Email: MIME (`multipart/*`, base64, quoted-printable, uuencode, nested `message/rfc822`)
  - PDF: stream extraction with `/FlateDecode`, `/ASCIIHexDecode`, `/ASCII85Decode`, `/LZWDecode` (including chained filter arrays)
  - HTML entity decoding + whitespace/case normalization
- **Daemon & protocol:** `PING`, `VERSION`, `VERSIONCOMMANDS`, `INSTREAM`, `FILDES` (`SCM_RIGHTS` for `clamdscan --fdpass`), `SCAN`, `CONTSCAN`, parallel `MULTISCAN`, true multi-hit `ALLMATCHSCAN`, `RELOAD`, `SHUTDOWN`, `STATS`, `IDSESSION`/`END`, `SIGHUP` reload, `SIGTERM`/`SIGINT` cleanup, `clamd.conf`-compatible `--config` file, socket mode, heuristic alerts (`--alert-encrypted`, `--alert-exceeds-max`), and hardened systemd unit (`systemd/clamlite.service`)
- **Result cache:** 16-shard concurrent cache keyed by `(db_generation, allmatch, size, BLAKE3)` (cryptographically collision-resistant, automatically cleared on DB reload)

Not supported:

- **Bytecode signatures:** `bytecode.cvd`
- **PCRE backreferences/lookarounds:** ~59 rules that require backtracking PCRE features
- **Fuzzy image hashes and icon groups:** ~190 rules
- **Executable packers (UPX, etc.), RAR/7z/CAB**
- **Phishing (`.pdb`, `.wdb`) and PUA databases** (matching `clamd` defaults)

## Security & Safety vs `clamd`

- **Memory-safe Rust** for all parsers (PE, ELF, Mach-O, ZIP, gzip, bzip2, xz, tar, OLE2/VBA, MIME, PDF, hex patterns) with checked arithmetic and strict resource limits.
- **No `SIGBUS` on concurrent file truncation:** external scanned files are never `mmap`'d directly (read into RAM up to 4 MiB or copied into a private unlinked `0600` temp file).
- **TOCTOU & FIFO/symlink defense:** scanned paths are opened with `O_NOFOLLOW | O_NONBLOCK` and `fstat`-verified as regular files (`S_ISREG`), preventing symlink swaps and FIFO worker-thread hangs.
- **ReDoS & decompression-bomb defense:** linear-time regex engine, capped ZIP header reservations, FAT/MiniFAT cycle detection in OLE2, bounded backtracking verify budgets, socket read + write timeouts, command-line length caps, structural `.cldb` validation on open, and Linux `PR_SET_NO_NEW_PRIVS` + hardened systemd service.

## Usage

```sh
cargo build --release

# 1. Download signatures with freshclam (it verifies Talos' digital signatures).
freshclam

# 2. Compile them (~18 s, ~735 MB peak RAM in this short-lived process).
clamlite compile -o /var/lib/clamlite/sigs.cldb /var/lib/clamav

# 3. Run the daemon (CLI flags or clamd.conf-compatible --config).
clamlite serve --db /var/lib/clamlite/sigs.cldb --socket /run/clamlite/clamlite.sock --socket-mode 0660
# or:
clamlite serve --config /etc/clamlite/clamlite.conf

# Parallel CLI scans
clamlite scan --db sigs.cldb [--threads N] [--allmatch] [--alert-encrypted] FILE_OR_DIR...
```

## How it stays fast with little memory

- **Trigger-only LDB indexing:** each logical expression AST is analyzed at compile time to select a minimal, rarest required trigger set (avoiding file-magic headers like `MZ`/`\x7fELF` when payload branches exist). This shrinks Target 1 from 1.03M anchors to ~202K (~5× smaller). Remaining subsignatures and PCREs are evaluated lazily with short-circuiting `AND`/`OR` only when a trigger fires.
- **64-bit word-blocked 3-bit Bloom filters:** each 4-byte anchor table checks 3 bits inside a single `u64` word (~0.07% FPR, ~45× fewer bucket probes than a 1-bit bitmap), with 4× unrolled scanning and nocase anchors folded directly into exact tables (zero nocase work in the hot loop).
- **Fixed-offset fast path:** ~52,000 narrow fixed-offset triggers (`0`, `EP`, `EOF`, `S0..Sn`, `SL`) live in `SEC_FIXED` and scan only ~1 KB of a file instead of polluting the full-file scan.
- **Target-contiguous layout:** subpatterns and programs are sorted by `(indexed, target)` on disk for tight RSS and cache locality.
