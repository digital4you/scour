# Security Policy

`scour` parses untrusted, potentially hostile files on a security boundary. We treat parser crashes, panics, resource-exhaustion bugs, sandbox escapes, and evasion bypasses in supported formats as security issues.

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.4.x` (`master`) | Yes |

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Use **GitHub Private Vulnerability Reporting** ([Security Advisories](https://github.com/digital4you/scour/security/advisories/new)) on this repository and include:

1. A clear description of the issue and its impact (crash/panic, DoS, auth/sandbox bypass, or evasion bypass).
2. Minimal reproduction steps and, if applicable, a sample file (base64-encoded or zipped with password `infected`) or HTTP request.
3. The `scour` version, OS/kernel version, and relevant flags/config.

### Response Commitment

`scour` is maintained on a best-effort open-source basis:

- **Acknowledgement:** Within 72 hours.
- **Triage & fix plan:** Within 7 days for confirmed parser crashes, DoS, or bypasses.
- **Disclosure:** Coordinated disclosure after a fix is released (we are happy to credit reporters in release notes and advisories).

## Scope

### In Scope
- **Parser & engine safety:** panics, aborts, integer overflows, infinite loops, ReDoS, zip/decompression bombs, or unbounded memory/CPU usage on crafted inputs (files, archives, Office docs, PDFs, emails, images, `.scdb`/`.scurl`/`.scsim` files, or signature files).
- **Server & API security:** HTTP/1.1 request smuggling, API-key authentication bypass, timing side channels, or DoS against `scour serve`.
- **Containment failures:** bypasses of the in-process Linux Landlock self-sandbox, seccomp profile, or `O_NOFOLLOW`/FIFO/TOCTOU protections.
- **Detection bypasses in supported parsers:** crafted inputs that evade extraction in formats `scour` explicitly supports (ZIP/APK/JAR including orphan LFHs & CD/LFH mismatches, RAR4/RAR5, 7z, TAR/GNU/PAX, GZIP/BZIP2/XZ/Zstd/LZ4, AR/DEB, RPM, ISO, DMG/HFS+, XAR, CAB, CHM, LZH, CPIO, TNEF, SZDD, BinHex, UPX PE+ELF, NSIS, OLE2/VBA, RTF, OneNote, PDF, MIME, HTML/SVG/PS1/JS/VBS/screnc deobfuscation).

### Out of Scope
- **Upstream signature gaps:** missed malware due to missing or outdated ClamAV®, YARA, or threat-intel signatures.
- **Intentionally unsupported formats:** `bytecode.cvd`, legacy executable packers beyond UPX/NSIS (ASPack, FSG, MEW, InstallShield, AutoIt, etc.), ARJ, Symbian SIS, and the 5 PCRE2-only `\K`/verb rules.
- **Insecure operator configurations:** running with `--sandbox=off`, exposing `--http` to untrusted networks without `--api-key` or TLS termination, or compiling untrusted signature databases on the public internet.

## Hardening & Continuous Fuzzing

- `scour` is written in pure Rust (`Apache-2.0`) with in-process Linux Landlock self-sandboxing in `scour serve`.
- Production release builds use `panic = "unwind"` with `catch_unwind` isolation around third-party format decoders (`image`, `tiff`, `zip`, `sevenz-rust2`, `lzma-rs`, `ruzstd`, `flate2`) and per-request `scour serve` scan workers so an upstream decoder panic cannot crash the daemon.
- Per-scan wall-clock DoS budgets (`--max-scan-time` / `max_scan_time_ms`) complement `--max-filesize`, `--max-scansize`, `--max-files`, and `--max-recursion`.
- 21 `libFuzzer` targets with format dictionaries (`fuzz/dicts/*.dict`) run under ClusterFuzzLite (ASan), alongside multi-threaded `--profile fuzz` (`overflow-checks = true`) mutation fuzzing and differential archive testing against `unzip`, `7z`, `tar`, and ClamAV.

## Hardened Deployment Recommendations

In production, always run `scour serve` with defense-in-depth containment:

1. Use the provided `FROM scratch` container (`deploy/Dockerfile`) with **Tier 2** (`deploy/docker-compose.tier2-strict.yml`) or **Tier 3 air-gapped Unix socket** (`deploy/docker-compose.tier3-airgap.yml`).
2. Keep `--sandbox=strict` enabled so startup fails closed if Linux Landlock is unavailable.
3. Set `--api-key` (or use `--http-socket` with `--network=none`), keep `--stream-max-length` and `--max-scan-time` tight to your application's upload budget, and run `scour compile` / `scour update` in a separate updater job rather than inside the serving container.
