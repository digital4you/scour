# Security Policy

`scour` parses untrusted, potentially hostile files on a security boundary. We treat parser crashes, resource-exhaustion bugs, sandbox escapes, and evasion bypasses in supported formats as security issues.

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` (`master`) | Yes |

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Use **GitHub Private Vulnerability Reporting** (*Security -> Advisories -> Report a vulnerability*) on this repository and include:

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
- **Parser & engine safety:** panics, aborts, integer overflows, infinite loops, ReDoS, zip/decompression bombs, or unbounded memory/CPU usage on crafted inputs (files, archives, Office docs, PDFs, emails, images, `.scdb` files, or signature files).
- **Server & API security:** HTTP/1.1 request smuggling, API-key authentication bypass, timing side channels, or DoS against `scour serve`.
- **Containment failures:** bypasses of the in-process Linux Landlock self-sandbox, seccomp profile, or `O_NOFOLLOW`/FIFO/TOCTOU protections.
- **Detection bypasses in supported parsers:** crafted inputs that evade extraction in formats `scour` explicitly supports (ZIP, RAR4/RAR5, 7z, ISO, XAR, Zstd, CAB, CPIO, TNEF, SZDD, BinHex, UPX, NSIS, OLE2/VBA, RTF, OneNote, PDF, MIME, HTML/SVG/script deobfuscation).

### Out of Scope
- **Upstream signature gaps:** missed malware due to missing or outdated ClamAV®, YARA, or threat-intel signatures.
- **Intentionally unsupported formats:** `bytecode.cvd`, legacy executable packers beyond UPX/NSIS (ASPack, FSG, MEW, InstallShield, AutoIt, etc.), ARJ, CHM, Symbian SIS, phishing URL/cert DBs (`.pdb`/`.wdb`/`.crb`), and the 5 PCRE2-only `\K`/verb rules.
- **Insecure operator configurations:** running with `--sandbox=off`, exposing `--http` to untrusted networks without `--api-key` or TLS termination, or compiling untrusted signature databases on the public internet.

## Hardened Deployment Recommendations

`scour` is early-stage (`v0.1`) and has not undergone an independent third-party security audit. In production, always run it with defense-in-depth containment:

1. Use the provided `FROM scratch` container (`deploy/Dockerfile`) with **Tier 2** (`deploy/docker-compose.tier2-strict.yml`) or **Tier 3 air-gapped Unix socket** (`deploy/docker-compose.tier3-airgap.yml`).
2. Keep `--sandbox=strict` enabled so startup fails closed if Linux Landlock is unavailable.
3. Set `--api-key` (or use `--http-socket` with `--network=none`), keep `--stream-max-length` tight to your application's actual upload limit, and run `scour compile` in a separate build/updater job rather than inside the serving container.
