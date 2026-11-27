# clamlite

A small virus-scanning daemon that uses the official ClamAV signatures and
speaks the clamd socket protocol, so existing clamd clients keep working.

The signatures are compiled into one file that the daemon memory-maps instead
of loading into its heap. The daemon itself stays at a few MB of RAM. The
signature data lives in the OS file cache, where the kernel can reclaim it
under memory pressure. Switching to a new signature set takes milliseconds,
with no doubling of memory and no pause in scanning.

## Measured against clamd 1.5.4 (same machine, same signatures)

| | clamd | clamlite |
|---|---|---|
| Resident memory, idle | ~1 GB | ~6 MB (2–3 MB anonymous) |
| Startup / signature reload | ~12 s, memory doubles unless scans are paused | ~1–2 ms, no extra memory |
| 15 MB Windows executable (not seen before) | 4.7–4.9 s | 1.2–2.3 s |
| 40 MB Linux binary (not seen before) | 2.8–3.2 s | 1.4–1.5 s |
| 3,000 generated samples, 597 MB | 16 min 36 s | 48–117 s |
| Samples detected (of 3,000) | 2,994 | 2,994 + 6 that clamd missed |
| False positives on 1,755 clean executables | – | 0 |

The machine was a loaded shared VM, so the timings are rough. The 3,000
samples were generated from randomly chosen signatures and scanned with both
engines.

## What it does and doesn't do

Supported:

- File hashes (`.hdb`, `.hsb`), PE section hashes (`.mdb`, `.msb`) and allow-lists (`.fp`, `.sfp`)
- Body signatures (`.ndb`) and logical signatures (`.ldb`), including
  wildcards, ranges, alternatives, the `i`/`w`/`a`/`f` modifiers,
  EP/section/EOF-relative offsets, count expressions, and the FileSize,
  EntryPoint, NumberOfSections and Container conditions
- Ignore lists (`.ign`, `.ign2`)
- Recursion into ZIP, gzip and tar, with OOXML (docx/xlsx/pptx) detection;
  limits on file size, scan size, depth and file count
- clamd protocol over a Unix socket and/or TCP: `PING`, `VERSION`,
  `INSTREAM`, `SCAN`, `CONTSCAN`, `MULTISCAN`, `ALLMATCHSCAN`, `RELOAD`,
  `SHUTDOWN`, `STATS`, `IDSESSION`/`END`

That covers 99.97% of the official signatures. The compiler prints what it
skips.

Not supported:

- **Bytecode signatures:** `bytecode.cvd`.
- **Regex rules:** logical signatures with PCRE subsignatures (~750).
- **Image-hash and icon rules:** fuzzy image hashes and icon groups.
- **Phishing and PUA databases.**
- **Patterns without at least 3 consecutive fixed bytes:** ~600.
- **Format unpacking:** OLE2/VBA macros, PDF streams, MIME mail, RAR/7z/CAB,
  and executable packers such as UPX. Malware hidden inside these formats is
  only found if a signature matches the raw bytes. This is where most of
  ClamAV's remaining detection advantage lies.
- **`FILDES`:** file-descriptor passing.

## Usage

```sh
cargo build --release

# 1. Download signatures with freshclam (it checks Talos' digital signatures).
freshclam

# 2. Compile them (takes ~30-40 s and ~1.3 GB peak RAM in this separate process).
clamlite compile -o /var/lib/clamlite/sigs.cldb /var/lib/clamav

# 3. Run the daemon.
clamlite serve --db /var/lib/clamlite/sigs.cldb --socket /run/clamlite/clamlite.sock

# One-off scans
clamlite scan --db sigs.cldb FILE_OR_DIR...
```

To pick up updates automatically, have freshclam recompile after each update:

```
# freshclam.conf
OnUpdateExecute /usr/local/bin/clamlite compile -o /var/lib/clamlite/sigs.cldb /var/lib/clamav
```

The compiler writes the new file under a temporary name and renames it into
place. The daemon checks the file every 60 seconds (`--check-interval`), or
immediately on `RELOAD`.

Defaults match clamd's: 100 MB per file, 400 MB per scan, nesting depth 17,
10,000 files per scan, 100 MB `INSTREAM` limit. Uploads larger than 4 MB are
spilled to an unlinked temp file in `--tmpdir` (default `$TMPDIR` or
`/var/tmp`), so they don't sit in anonymous memory.

## How it stays fast with little memory

- **Anchors.** Each pattern is indexed by one 4-byte window: the one least
  likely to occur in clean files, according to a byte-pair model of real
  executables and text (`src/model.bin`, built by `src/bin/gen_model.rs`).
  Each table entry also carries 4 confirmation bytes at a fixed distance, so
  most false candidates are rejected before full verification.
- **Patterns with `*` gaps** are split into separately anchored parts, and the
  order of the parts is checked at the end of the file.
- **Backtracking.** Matching commits to the leftmost segment across unbounded
  gaps, and remembers failure positions per pattern, so no pattern searches
  the whole file more than once.
- **Identical subpatterns are stored once.** 1.55M references map to 1.13M
  unique patterns.
