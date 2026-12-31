# scour — Low-Memory ClamAV (`clamd`) Alternative in Pure Rust

[![CI](https://github.com/digital4you/scour/actions/workflows/ci.yml/badge.svg)](https://github.com/digital4you/scour/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust 1.101+](https://img.shields.io/badge/rust-1.101%2B-orange.svg)](Cargo.toml)

A fast, low-memory, **drop-in ClamAV® (`clamd`) alternative** and Landlock-sandboxed **malware, upload security, CDR & ICAP scanning engine** written in pure Rust.

`scour` compiles official ClamAV® signature databases, YARA rules, and threat-intel hash feeds into a single read-only memory-mapped database (`.scdb`), then serves:
- A modern JSON **HTTP/1.1 REST API** (`POST /scan`, `POST /sanitize`, `POST /url`, Prometheus `/metrics`)
- A **stateless `clamd` `INSTREAM` / `FILDES` drop-in adapter** for Nextcloud, Postfix, Rspamd, Amavis, and Mailcow
- A pure-Rust **RFC 3507 ICAP/1.0 server** (`--icap-tcp`) for Squid, HAProxy, and Envoy web proxies
- A **CI / Pre-Commit SARIF 2.1.0 security gate** (`scour ci-check`) and an optional **Linux & macOS desktop antivirus GUI** ([`scour-desktop`](https://github.com/digital4you/scour-desktop), a modern ClamTk alternative)

Idle memory stays around **6–9 MiB RSS (<1 MiB anonymous RAM)** compared to **~1 GiB for `clamd`** (161× less), startup takes **~10 ms** vs ~15 s (1,425× faster), and live database reloads happen with zero memory doubling and zero scan pause.

> **Migration & Integration Guides:** [Replacing ClamAV / `clamd` (Nextcloud, Docker, Rspamd, Squid ICAP, Desktop)](docs/clamav-alternative.md) · [OpenAPI 3.1 Spec](docs/openapi.yaml) · [Desktop Antivirus UI (`scour-desktop`)](https://github.com/digital4you/scour-desktop)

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
  - Optional `ml` (quad-family zero-day score, Saabas feature-group attribution, OOD disagreement, `byte_cnn_score` + `byte_cnn_region`) and `prompt_shield` (AI/RAG prompt-injection & invisible Unicode steganography findings)
  - Per-request policy query overrides: `?allmatch=1`, `?policy=strict`, `?alert_macros=1`, `?alert_pdf_js=1`, `?alert_svg_script=1`, `?alert_polyglot=1`, `?alert_encrypted=1`, `?alert_lnk=1`, `?alert_mime_mismatch=1`, `?alert_phishing_ssl=1`, `?alert_phishing_cloak=1`, `?alert_prompt_injection=1`
  - `POST /scan?attachment_details=1` scans all email attachments within the configured limits and adds `flagged_attachments` to the response. Each finding includes the one-based MIME part position, the supplied filename (or `null`), and the matching signatures. Detections inside attached archives or forwarded messages are attributed to the enclosing attachment. Detailed email scans bypass the result cache.
- `POST /sanitize` — pure-Rust **Content Disarm & Reconstruction (CDR)** endpoint (`?strict=1&strip_prompts=1&reject_infected=1&mode=raw|json`): rebuilds images (PNG/JPEG/GIF/BMP/TIFF/WebP) stripping EXIF/ICC/polyglots, disarms PDFs in-place (preserving exact `xref` byte offsets, including `#xx` hex-obfuscated `/JavaScript`/`/OpenAction`/`/Launch` + trailing polyglots), rebuilds OOXML (DOCX/XLSX/PPTX) dropping VBA macros/ActiveX/external XXE rels/DDE, cleans SVG/HTML scripts, and strips invisible Unicode stego & prompt injections.
- `GET /health` — unauthenticated health/readiness probe with DB version, loaded ML specialists (`embedded_script`, `embedded_byte_cnn`), and active Landlock sandbox status
- `GET /stats` — JSON scan, cache, and memory statistics (with `delta_cache` also `cache_delta_hits`, `delta_loaded`; see [Delta Result Cache](#delta-result-cache-after-signature-updates))
- `GET /metrics` — Prometheus text exposition metrics (`scour_scans_total`, `scour_infected_total`, `scour_cache_*`, `scour_rss_bytes`)
- `POST /reload` — atomic zero-downtime `.scdb` reload
- Optional bearer / `X-API-Key` authentication (constant-time comparison)

### Signature Engines & Threat Feeds
- **ClamAV® signatures:** `.hdb`/`.hsb`/`.mdb`/`.msb` hashes, `.fp`/`.sfp` allow-lists, `.ndb`/`.ldb` body & logical rules, `.cdb` container rules (133/133 official + Sanesecurity `foxhole`), PCRE subsignatures (1,201 rules: ReDoS-safe linear regex + backtrack-capped `fancy-regex`), `fuzzy_img#` perceptual image hashing, PE `.rsrc` `.idb` icon hashing (222 rules), PE `VI:` VersionInfo, `ByteCmp`, `HandlerType`, optional `--include-pua` (+14,681 rules)
- **YARA compiler frontend:** compile `.yar`/`.yara` rules directly into Scour's trigger-indexed engine
- **Threat-intel hash feeds:** import flat `.sha256`, `.md5`, `.sha1`, and MalwareBazaar `.csv` feeds
- **Similarity hashes:** PE import hash (as ClamAV), TLSH and ssdeep (as the reference tools), and matching against compiled known-bad lists, reported without changing the verdict by default ([details](#file-similarity-hashes))

### Quad-Family Pure-Rust Zero-Day ML, Micro-Emulator & AI/CDR Defenses
Zero C/C++/ONNX/PyTorch runtime dependencies and zero extra Cargo crates:
- **Scour-ML v3 Tri-Family Suite (`.scml` v2, 9 specialists):** Stage-1 fast gatekeeper (`~25 µs`, clearing 39.5%–85.4% of clean binaries at `0.00%` TPR loss) feeding 6× multi-view & focal-loss LightGBM models (`16B FastNode` + 8-lane ILP), branchless CatBoost oblivious trees (`.scob`), zero-allocation Int8 Residual Tabular MLP (`.smlp`), native `PdfStruct` (31-dim object graph) & `ApkStruct` (416-dim AXML manifest) co-specialists, and embedded `Scour-Script v3` (`284 KiB`, ROC-AUC `0.99875`, `0/621` held-out Ubuntu script FP).
- **Embedded `MalConv-Nano` v1.1 Int8 Byte-CNN (`.scnn` v1, 71.3 KiB built into every binary):** 4th independent neural raw-byte architecture (`68,745` Int8 params, AVX2 + SSE4.1 + ARM64 NEON SIMD, zero-download offline PE/ELF coverage). Scans a deterministic 3-region viewport (`Header 4 KB | EntryPoint 4 KB | Tail 4 KB`) with per-region attribution: **`0.99764`** ROC-AUC on held-out `binary-30k` test (`3,848` PE+ELF; ELF `0.99968` with `0/841` FP, PE `0.99680`), **`0.99712`** on `DikeDataset` PE test (`1,437`), **`0 / 1,464` (0.000%) FP** on strictly held-out Ubuntu `/usr/bin` + `/usr/sbin` system ELFs (both standalone and fused), and `<= 0.00005` Python↔Rust parity.
- **Zero-OS-Execution x86\_64 Micro-Emulator (`scour emu`):** bounded 256 KiB pure-Rust memory emulator (`<= 50k` insns, impossible to escape) wired into Stage-2 OOD escalation; unpacks custom XOR-crypter stubs from `0/20` static → **`20/20` (100%)** in `< 1 ms`.
- **Pure-Rust Content Disarm & Reconstruction (`POST /sanitize`, `scour sanitize`):** rebuilds untrusted uploads into clean, active-content-free files — images (PNG/JPEG/GIF/BMP/TIFF/WebP), offset-preserving PDFs, OOXML (`docx`/`xlsx`/`pptx`), OpenDocument (`odt`/`ods`/`odp`), bounded recursive ZIPs, SVG/HTML, and UTF-8 text.
- **QR-Code "Quishing" Decoder (`scour qr` + automatic image scan):** pure-Rust ISO/IEC 18004 QR decoder (Versions 1–14, GF(256) Reed-Solomon error correction) extracts embedded URLs from scanned PNG/JPEG/GIF/BMP/TIFF/WebP images directly into `scour`'s offline `.scurl` blocklist & phishing heuristics.
- **AI / RAG Prompt-Injection & Stego Firewall (`?alert_prompt_injection=1`, `--alert-prompt-injection`, `scour ci-check --sarif`):** detects & decodes `U+E0000..=U+E007F` Unicode Tag ASCII smuggling, BiDi Trojan Source overrides (`CVE-2021-42574`), zero-width stego runs, hidden PDF/OOXML/image metadata, and instruction-override/tool-hijack/exfil prompts — with ready-to-use GitHub Actions & pre-commit SARIF 2.1.0 gating.
- **Enterprise Gateway & SIEM Integrations (`--icap-tcp`, `--audit-log`, `--syslog-addr`, `--webhook-url`):** pure-Rust RFC 3507 **ICAP/1.0** (`OPTIONS`, `REQMOD`, `RESPMOD`, `Preview` + `100 Continue`, `Allow: 204`, HTTP 403 block page) for Squid/HAProxy/Envoy, plus non-blocking rotated **JSONL**, **RFC 5424 Syslog + ArcSight CEF**, and **Webhook** (Slack/Discord/ntfy/SIEM) audit sinks.
- **Proactive Kernel App Isolation (`scour shield` — Linux Landlock & macOS Seatbelt):** runs desktop & developer apps normally while blocking access to 26+ Credential Vault (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, keyrings/Keychains) and Persistence paths (`EACCES`), with `dev-agent` and custom folder profiles.
- **Autonomous Endpoint Defense (`scour agent`, `scour sensor`, `scour native-host`, `scour edr`, `scour netgraph`, `scour detonate`, `scour posture`, `scour soc`, `scour ai-model`):** Linux & macOS endpoint agent with persistent config/exclusions/trusted hashes, optional Linux `fanotify` kernel sensor, live Process ↔ Network Attack Graph with `.scurl` C2 IP correlation & active enforcement, multi-distro/Brew/lockfile OSV CVE audits, persistence baseline drift tracking, USB removable-media auto-scan, Zero-Cloud Browser Companion Native Messaging host, and warm local `llama-server` support.

### Deep Pure-Rust Unpacking & Content Analysis (Zero C Dependencies)
- **Archives:** ZIP (Deflate, Deflate64, BZip2, split-ZIP, OOXML + external `.rels`), **RAR4 (v2/v3) & RAR5** (solid & non-solid Store + LZSS/Huffman + RAR5 Delta/E8/E8E9/ARM filters + `.cdb` + encryption detection), **7-Zip (`.7z`)**, **ISO-9660 / Joliet (`.iso`)**, **macOS XAR / `.pkg`**, **Apple disk images (`.dmg` UDIF: raw, zero, zlib, bzip2 and ADC chunks) with HFS+ / HFSX volumes** (data and resource forks, `decmpfs` zlib), **Zstd (`.zst`)**, **MS-CAB (`.cab`: stored, MSZIP, LZX)**, **LHA / LZH** (header levels 0 to 3; `-lh0-`, `-lh1-`, `-lh4-` to `-lh7-`, `-lz4-`), **CHM** (compiled HTML help, LZX), **CPIO** (newc/CRC/odc/bin-LE/BE), **SZDD** (LZSS), **BinHex 4.0 (`.hqx`)**, gzip, bzip2, xz/LZMA, tar, plus **polyglot / SFX trailing-ZIP**
- **Executables, Shortcuts & Installers:** **UPX** (PE & ELF: NRV2B/2D/2E/LZMA + x86 unfilter + PE rebuild), **NSIS** (solid & non-solid: LZMA/Deflate/BZip2), **Windows `.lnk` Shell Links** (command/arg extraction + LOLBin detection), **embedded PE dropper** extraction, **PE Authenticode** presence signal, and **PE overlay** scanning
- **Office & MSI:** OLE2 / CFBF + MS-OVBA VBA macro decompression + `\x01Ole10Native` embedded payloads + **`.msi` embedded CAB** extraction + PowerPoint `ExOleObjStg` + RTF `\objdata` + OneNote (`.one` desktop & WebApp)
- **Email:** smuggling-hardened MIME (`multipart/*`, RFC-822 comments, RFC-2231 continuations, unquoted/escaped boundary variants, base64, quoted-printable, uuencode, **MS-TNEF `winmail.dat`**, nested `message/rfc822`)
- **PDF:** empty-password RC4/AES-128/**AES-256 (`R=5` & PDF 2.0 `R=6`)** decryption, `/ObjStm` unpacking, `/JS`/`/JavaScript`/`/Launch` extraction, `/FlateDecode`/`/ASCIIHexDecode`/`/ASCII85Decode`/`/LZWDecode`
- **Web & Scripts:** HTML normalization, generic `data:<mime>;base64,...` URI extraction, SVG `<script>`/event detection, and HTML smuggling `atob()` / PHP `base64_decode`/`gzinflate` / PowerShell `-enc` deobfuscation

### Optional Stateless `clamd` Adapter
Enable `--clamd-socket` and/or `--clamd-tcp` for zero-code drop-in integration with Nextcloud, Postfix, Rspamd, Amavis, or `clamd` client libraries. Supports stateless `INSTREAM`, `FILDES` (`SCM_RIGHTS`), `PING`, `VERSION`, `VERSIONCOMMANDS`, `STATS`, `IDSESSION`/`END`, `RELOAD`, `SHUTDOWN`. Legacy host-filesystem commands (`SCAN`/`MULTISCAN`) are intentionally omitted so the daemon never needs host filesystem read access.

### Local URL Lookup
`scour url-compile` turns local blocklist feeds (URL lists, domain lists, hosts files, IP lists) into a separate memory-mapped URL database (`.scurl`, replaced atomically, independent of the `.scdb`), and `scour url` / `POST /url` look URLs up in it. **Lookups are local: no URL is sent anywhere.** URLs are canonicalised and expanded into host-suffix/path-prefix expressions following the [Google Safe Browsing rules](https://developers.google.com/safe-browsing/v4/urls-hashing); the database stores 8-byte SHA-256 prefixes of those expressions, not the URLs. A URL is reported as **listed** (feed, kind, matching expression) or **not listed**. *Not listed only means no local feed lists it; it does not mean the URL is safe.* Every URL also gets offline [heuristic signals](#url-heuristics) and a score; from score 4 it is reported as suspicious, with the reasons.

- **Entry kinds:** a URL from a URL feed matches the same host and path with any query (not other paths, not other subdomains); a URL whose path is `/` counts as a host entry. A host/domain entry matches that host and all its subdomains, never its parent. An IP entry matches that IP as host.
- **Over-broad entries are rejected at compile time** and counted per reason: single labels, public suffixes (embedded [Public Suffix List](https://publicsuffix.org/), ICANN and private sections, so `github.io` or `co.uk` cannot block a whole platform or country), implausible hosts, reserved IPs. Hosts under a TLD missing from the suffix list are accepted (a stale list must not drop real listings) and counted per feed in the database info (`unknown_tld` in `/health`). `--psl FILE` uses a newer list than the embedded one; `scour update` refreshes it daily.
- **Allow-list:** host and IP entries never apply to allow-listed hosts and their subdomains (`=host` for the exact host only); URL entries still do. A short built-in list covers multi-tenant platforms and URL shorteners (`scour url-compile --list-defaults`); add your own with `--allow FILE` or drop it with `--no-default-allow`.
- **Popular-domain guard:** a single feed listing a well-known site is far more likely a mistake than the whole site being malicious. `--popular FILE` takes a popularity ranking in rank order (one `DOMAIN` per line, `RANK,DOMAIN` as in Tranco or Cisco Umbrella, or a CSV with a `Domain` column such as the Majestic Million); host entries for its first `--popular-top` domains (default 10,000), or `www.` plus one, are dropped, and so are URL entries for their root page (path `/` with a query), which match the home page. Other subdomains, URL entries with a longer path and IP entries stay, so a phishing page on a path or on a tenant subdomain of such a site is still listed. Nothing is dropped silently: the count per feed is in the summary and the database info (`popular-domain` rejections, `popular_dropped` in `/health`), and every dropped entry (feed, line, kind, host, rank) is listed in `OUT.scurl.popular-dropped.tsv` next to the database. Without a list the compile still works and warns that host entries are not checked. The same domains are stored in the database for the [URL heuristics](#url-heuristics) (lookalike, confusable and brand signals); without them those signals are off.
- **Link wrappers are unwrapped offline:** destinations embedded in Microsoft Safe Links, Proofpoint URL Defense (v1/v2/v3), Google, Barracuda, Amazon SES, Facebook, LinkedIn, YouTube and Slack redirect links, and generically any parameter or path segment holding an http(s) URL (also base64-encoded), are looked up too, up to 5 levels and 16 URLs per input. Every level is checked and reported; the outer URL is never replaced by the inner one. Shorteners and click trackers with opaque tokens (bit.ly, SendGrid, Mailchimp, ...) are not resolved: when nothing matches, the result is "not listed, destination unknown (opaque redirector)". The list is overridable (`--redirectors FILE`, `--no-default-redirectors`).

```sh
scour url-compile -o /var/lib/scour/urls.scurl \
    cert-pl:domains:/var/lib/scour/feeds/domains.txt phish:urls:/var/lib/scour/feeds/phishing-links.txt
scour url --db /var/lib/scour/urls.scurl --explain 'https://nam02.safelinks.protection.outlook.com/?url=https%3A%2F%2Fexample.com%2F'
scour serve --db /var/lib/scour/sigs.scdb --url-db /var/lib/scour/urls.scurl --http 127.0.0.1:8080
curl -H "X-API-Key: $SCOUR_API_KEY" --data '{"urls":["http://example.com/login"]}' http://127.0.0.1:8080/url
```
`POST /url` takes up to 100 URLs (8 KiB each, 1 MiB body); the server reloads the URL database when the file changes (checked every `--check-interval`, or `POST /url/reload`, or `SIGHUP`) without touching the signature database, and `/health` shows its entry counts and build time.

#### URLs in scanned files
With a URL database loaded (`scour serve --url-db`, `scour scan --url-db`), the scanner also takes URLs from everything it looks at (the file and every object decoded from it: archive members, mail parts, PDF streams, Office parts, embedded files) and looks them up locally, link wrappers included. Without a URL database no URL is extracted and the output is unchanged. **Signature results never change:** URL findings are only added.

- **Generic pass, every object:** `http://` and `https://` URLs and `www.` hosts (followed by a path or a word boundary) in ASCII/UTF-8 and UTF-16LE text; trailing punctuation and unbalanced brackets are dropped, XML namespace names (`xmlns="http://..."`) and quoted-printable text in raw mail (the decoded part is checked on its own) are skipped.
- **Markup attributes** (`href`, `src`, `action`, `formaction`, `background`, `poster`, `data`, `codebase`, `cite`, OOXML relationship `Target`, meta refresh `content`) in HTML, SVG/XML, mail bodies and text that starts with `<`: entities (`&#104;`, `&#x2F;`, `&colon;`, ...) are decoded, and what browsers accept is followed: tabs and newlines inside the value, backslashes, missing or extra slashes after `http:`, scheme-relative `//host`. Percent-escapes are decoded by the canonicaliser.
- **PDF `/URI`** link actions: literal strings with escapes, hex strings, UTF-16BE, in object streams, and decrypted for empty-password encryption.
- **RTF:** text after decoding `\'hh` and `\uN` escapes and dropping groups and control words, so a `HYPERLINK` field split into runs or escaped character by character is found.
- **`.url` Internet shortcuts** (`URL=`, `BASEURL=`). **`.lnk` targets and arguments**, **Office binary (`.doc`, `.xls`) hyperlinks** and **DOCX/XLSX external relationships** are covered by the passes above (UTF-16LE text, relationship parts).
- **QR codes in scanned images:** PNG, JPEG, GIF, BMP, TIFF, and WebP images are decoded offline via `scour`'s pure-Rust ISO/IEC 18004 QR decoder (Versions 1–14 with Reed-Solomon error correction) and extracted URLs are tagged with source `"qr-code"`.
- **Not extracted:** URLs without `http(s)://` or `www.` (bare `example.com/path`, `hxxp://`, other schemes such as `ftp:`), URLs built by scripts or split across PDF text operators, URLs rendered as raster text (OCR) or in compressed data that the scanner does not unpack, UTF-16BE text outside PDF strings, other encodings (UTF-32, EBCDIC), and markup attributes other than those listed.

A listed URL becomes the finding `Url.Listed.FEED.KIND` (`KIND` is `host`, `url` or `ip`, e.g. `Url.Listed.cert-pl.host`), a name that cannot be mistaken for a signature. URLs that end at an opaque redirector (a shortener whose destination is not in the link) are not findings; they are counted. What a finding does depends on `--url-policy` (`url_policy` in `[server]`):

| Policy | CLI (`scour scan`) | HTTP `/scan` | clamd adapter |
|---|---|---|---|
| `off` | no extraction, output as without a URL database | no extraction, no `urls` field | no extraction |
| `report` (default) | `PATH: NAME LISTED URL (...)` lines after the verdict; verdict, exit code and `Infected files` unchanged | `urls` object with the details; `infected`, `verdict` and `matches` unchanged | no extraction (a reply has no place for a report), replies unchanged |
| `alert` | the name counts like a heuristic detection: `PATH: NAME FOUND`, exit code 1, plus the `LISTED` lines | the name is added to `matches`, `infected` is true, `urls` as above | `stream: NAME FOUND` |

`report` is the default because scour's other heuristic alerts (`--alert-macros`, `--alert-encrypted`, `--alert-pdf-js`, ...) are also opt-in: a link to a listed host is evidence, not proof (feeds list compromised sites and lag behind clean-ups), so it should not block mail or uploads until the operator decides it does. HTTP clients can raise it per request with `/scan?alert_url=1` or `policy=strict`; `/health` shows the server's setting as `url_policy` when a URL database is configured. In `alert` mode a URL name never replaces a signature result: in first-match mode it is reported only when no signature matched, with `--allmatch` (or `allmatch=1`) it comes after the signature names. In first-match mode the scan stops at the first signature match, so URLs in objects after it are not extracted.

The `urls` object of `/scan`: `policy`, `candidates` (URLs taken from the content, duplicates included), `checked` (distinct canonical URLs looked up), `listed`, `opaque_redirectors`, `names`, `findings` (each with `name`, `feed`, `kind`, `expression` that matched, canonical `url` cut to 512 bytes, `level`/`via`/`found_as` for a URL found inside a link wrapper, `object` path inside the file such as `zip/1:pdf/2:text`, `object_type`, `source` extractor), `more_findings`, `truncated` (URLs cut to the length limit), `limits_reached` (`objects`, `file`, `candidates`) and `limits`.

**Limits** (per scanned file; a result says when one was reached, `URL check limits reached: ...` on the CLI): URLs longer than 4,096 bytes are cut (the host still counts); at most 1,000 distinct URLs per object and 2,000 distinct canonical URLs per file are looked up; at most 100,000 candidates (duplicates included) are examined per file; markup attribute values longer than 24 KiB are not examined; at most 32 findings are described (all are counted). Each lookup takes a few microseconds. The server's result cache keys results by the URL database version and policy too, so a reloaded URL database applies at once.

```sh
scour scan --db sigs.scdb --url-db urls.scurl ~/Downloads
scour scan --db sigs.scdb --url-db urls.scurl --url-policy alert --allmatch mail.eml
```

#### URL heuristics
A URL that no feed lists can still look like phishing. Every URL that `scour url`, `POST /url` or a file scan looks up (every unwrapping level) also gets **offline signals** computed from the URL itself and from two parts of the URL database: the Public Suffix List used at compile time and the popular domains (`--popular`, see the popular-domain guard). Each signal has a stable id, a weight and a one-line detail. **Score** = sum of the weights of the distinct signals of one URL (one level; a kind counts once, with its highest weight); a URL with an embedded destination is scored per level and the highest level counts. A score of **4 or more** makes the URL **suspicious**. Wording stays factual: `listed`, `not listed`, `suspicious: REASONS`; a low score is just a score, never "safe".

| Weight | Signal | Fires when | Phishing hosts | Legit hosts | Corpus URLs | Doc URLs |
|---|---|---|---|---|---|---|
| 4 | `lookalike` | the registrable name is not popular but spells a popular name once look-alike characters are read as letters (`0`→`o`, `1`→`l`, `rn`→`m`, `vv`→`w`; popular name of 5+ letters, rank ≤ 10,000): `paypa1.com`, `rnicrosoft.com` | 0.002% | 0.0003% | 0 | 0 |
| 4 | `confusable` | an internationalised label reads as a popular name (4+ letters, rank ≤ 10,000) once Cyrillic, Greek, Armenian look-alikes and Latin letters with diacritics are replaced (own table): `аррӏе.com`, `pаypal.com` | 0 | 0.0003% | 0 | 0 |
| 4 | `popular-prefix` | a popular registrable domain forms leading labels under another registrable domain: `paypal.com.account-check.example` | 0.001% | 0 | 0 | 0 |
| 4 | `userinfo-host` | the user name before `@` looks like a host: `https://bank.example@evil.test/` | – | – | 0 | 0 |
| 4 | `ip-obfuscated` | the IPv4 host is written as one decimal number, hex, octal, fewer than four parts or IPv4-mapped IPv6 (`http://3232235777/`) | – | – | 0 | 0 |
| 4 | `encoded-host` | the host contains percent-escapes (`evil%2Ehost.example`, `key.com%00fake.example.com`) | – | – | 0.19% (3) | 0.003% |
| 3 | `mixed-script` | one label mixes Latin with Cyrillic, Greek or Armenian letters | 0 | 0 | 0 | 0 |
| 2 (3) | `digits` | the registrable name has 4 or more digits (8 or more: 3) | 18.7% | 1.24% | 0 | 0.013% |
| 2 | `brand-subdomain` | a subdomain label, or a hyphen-separated part of one, is a popular name (5+ letters, rank ≤ 10,000) that does not own the registrable domain: `allegro.8567345.lat` | 3.7% | 0.007% | 0.32% | 0.19% |
| 2 | `private-suffix` | the host is under a Public Suffix List private-section suffix (shared hosting, dynamic DNS, site builders: `github.io`, `netlify.app`, `duckdns.org`) | 3.7% | 0.20% | 0.58% | 2.1% |
| 2 | `deep-subdomains` | 4 or more subdomain levels, not counting `www` | 0.006% | 0 | 0 | 0 |
| 2 | `ip-public` | the host is a public IP address | – | – | 0.45% | 0.003% |
| 2 | `userinfo` | a user name or password before the host | – | – | 0.58% | 0.028% |
| 1 (2) | `long-host` | the host has 40 or more characters (50 or more: 2) | 3.0% | 0.087% | 0.13% | 0.13% |
| 1 | `hyphens` | 4 or more hyphens in the host | 0.43% | 0.078% | 0.13% | 0 |
| 1 | `punycode` | the host has internationalised (punycode) labels | 0.21% | 0.14% | 0 | 0.008% |
| 1 | `ip-private` | the host is a private, loopback, link-local, documentation or reserved address (the detail says which) | – | – | 0.84% | 0.04% |
| 1 | `port` | a non-standard port (`:443`/`:080` on the matching scheme do not count) | – | – | 0.97% | 0.08% |
| 1 | `exe-path` | the path ends in an executable or script file name (`.exe`, `.scr`, `.msi`, `.hta`, `.vbs`, `.ps1`, `.jar`, `.apk`, `.lnk`, `.iso`, ...; not `.js`) | – | – | 0.06% | 0.01% |
| 1 | `redirector` | an opaque redirector or shortener (destination unknown offline) | 0.005% | 0.0003% | 0.45% | 0.12% |
| 1 | `open-redirect` | a destination URL is embedded in a host that is not a known link wrapper (generic rule: `?target=https://...`) | – | – | 0.06% | 0.15% |
| | **suspicious (score ≥ 4)** | | **5.2%** | **0.0035%** | **0.19% (3)** | **0.013%** |

Measured on 127,133 CERT Polska phishing domains (as `https://DOMAIN/`), 1,980,000 legitimate URLs (`https://DOMAIN/` and `https://www.DOMAIN/` for Majestic Million ranks 10,001 to 1,000,000, i.e. beyond the popular-list cut-off, so none of them is exempt as popular), the 1,554 URLs extracted from the clean tika, cpython and ClamAV source corpora and 39,990 URLs extracted from `/usr/share/doc` (a second clean set with real subdomains and paths); "–" means the host lists cannot show the signal (no user names, ports, paths or IP hosts in them). The three suspicious corpus URLs are ClamAV phishing-detection test URLs with `%00`/`%23` in the host. Popular registrable domains are exempt from the lookalike, confusable, brand, prefix and name-form (`digits`, `long-host`, `hyphens`, `deep-subdomains`) signals; a subdomain label equal to the owner's own name (`debian.pages.debian.net`) is not a foreign brand.

**Dropped after measurement** (they fired more often on legitimate tail domains than on phishing): one-edit typos of a popular name (insertions, deletions, substitutions, transpositions: 0.016% of phishing vs 0.071% of legitimate hosts even for top-1,000 names of 7+ letters; `jython.org`/`python.org`, `acme.com`/`acma.gov.au`), a popular name as the whole registrable name under another suffix (`amazon.pl`-style: 0.04% vs 1.1%) and a popular name as one hyphen-separated word of the registrable name (`brand-login.example`: 0.26% vs 0.12%). Reading the popular name through the look-alike map as well (`stern` as `stem`) matched ordinary words (`stem.org.uk`, `emet.hu`), so only the attacker's direction is checked; `cl`→`d` was not added because it turns ordinary words into others (`clear`/`dear`).

**Settings.** `scour url` and `POST /url` always show signals and score (`--explain` lists every signal with weight and meaning and the registrable domain per level; `--json` and `POST /url` add `suspicious`, `score`, `score_level`, `signals` and per chain level `score`/`signals`; `url_db` in the `POST /url` reply carries `popular` and `suspicious_threshold`). Their exit status and `status` stay about listing only. In file scans, suspicious URLs are a separate setting from listed ones, `--url-heuristics` (`url_heuristics` in `[server]`), and **never change a verdict by default**:

| `--url-heuristics` | CLI (`scour scan`) | HTTP `/scan` | clamd adapter |
|---|---|---|---|
| `off` | no signals computed | no suspicious findings | – |
| `report` (default) | `PATH: Url.Suspicious.SIGNAL SUSPICIOUS URL (score N: signal: detail; ...)` lines next to the `LISTED` lines; verdict, exit code and `Infected files` unchanged; `Files with suspicious URLs` in the summary | `urls` gains `heuristics`, `suspicious_threshold`, `suspicious` (count), `suspicious_names`, `suspicious_findings` (`name`, `score`, `signals`, `url`, `level`, `via`, `found_as`, `object`, `object_type`, `source`), `more_suspicious`; verdict unchanged | replies unchanged |
| `alert` | the name counts like a heuristic detection (`FOUND`, exit code 1) | added to `matches`, `infected` true | `stream: Url.Suspicious.SIGNAL FOUND` |

`SIGNAL` is the signal with the highest weight (`Url.Suspicious.lookalike`). `--url-policy off` turns all URL work off, heuristics included; `--url-policy alert` makes only listed URLs count. `alert_url=1` and `policy=strict` raise listed URLs only, never heuristics. A suspicious URL that is also listed gets both findings. As with listed URLs, a suspicious name never replaces a signature result. `/health` shows `url_heuristics`; `scour url-compile --list-defaults` prints the signal table.

**Limits.** The signals see only the URL: they know nothing about the page, the registration date or the hosting, so a phishing page on an ordinary-looking new domain scores 0 (most CERT Polska domains are such bulk registrations, which is why only about 5% of them reach the threshold). The confusable table covers Latin diacritics, Cyrillic, Greek and Armenian look-alikes, not every script. Popularity comes from a link-based ranking that also contains some lookalike and spam domains beyond the cut-off. The Public Suffix List is the one used at compile time. Costs: in single-thread scans of the tika and cpython corpora extraction, lookups and heuristics together took 3.3% and 3.6% of the scan time, the heuristics alone 0.2% and 0.4%; opening a URL database with 127,000 entries and 10,000 popular domains takes about 20 ms (10 ms without the popular domains).

**Database format.** The popular domains (rank order) and the Public Suffix List rules are sections of the `.scurl` file, format version 2 (1.8 MB with the CERT Polska list and 10,000 popular domains, 0.13 MB more than without them). A version 1 file is rejected with a message to rebuild it (`scour url-compile` or `scour update --url-only`).

#### URL feeds (`scour update --url-only`)
`scour update --url-db FILE.scurl` downloads the enabled URL feeds into `FEEDS_DIR/url/`, compiles them when anything changed and optionally asks a running server to reload (`--url-reload-url`). With `--url-only` it touches no signature feed, so it can run every few minutes on its own schedule; each feed is still fetched at most as often as its provider allows. Opt-in feeds print their terms note when used; check the terms before enabling one.

| `--url-feeds` id | Default | Source and format | At most every | Terms |
|---|---|---|---|---|
| `cert-pl` | on | [CERT Polska Warning List](https://cert.pl/en/warning-list/), domains (subdomains included) | 5 min | any use, including commercial |
| `phishing-database` | opt-in (see below) | [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) ACTIVE links and domains (phish.co.za, GitHub raw as fallback) | 60 min | MIT |
| `feodo` | on | [abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/) botnet C2 IPs (may legitimately be empty) | 5 min | CC0 |
| `urlhaus` | opt-in, Auth-Key | [abuse.ch URLhaus](https://urlhaus.abuse.ch/) online malware URLs, CSV | 5 min | abuse.ch: free for not-for-profit fair use; commercial use needs a Spamhaus subscription |
| `threatfox` | opt-in, Auth-Key | [abuse.ch ThreatFox](https://threatfox.abuse.ch/) URL, domain and IP:port IOCs of the past 6 months, zipped CSV | 60 min | as URLhaus |
| `openphish` | opt-in | [OpenPhish](https://openphish.com/) Community Feed, URLs | 60 min | no commercial use (including security operations) without written consent |
| `phishtank` | opt-in, app key and user name | [PhishTank](https://phishtank.org/) verified online phishing URLs, gzipped CSV | 60 min | PhishTank's own terms; downloads are rate-limited |
| `hagezi-tif`, `hagezi-tif-medium`, `hagezi-tif-mini` | opt-in | [HaGeZi Threat Intelligence Feeds](https://github.com/hagezi/dns-blocklists), domains (subdomains included) | 60 min | GPL-3.0, partly compiled from third-party sources |

- **Keys:** `--abusech-key` or `ABUSECH_AUTH_KEY` (urlhaus, threatfox; the key is part of the download URL and is redacted in messages), `--phishtank-key`/`PHISHTANK_APP_KEY` and `--phishtank-user`/`PHISHTANK_USER` (PhishTank asks for the User-Agent `phishtank/USERNAME`). Other feeds send the generic scour User-Agent.
- **Offline entries are dropped:** URLhaus rows marked `offline` and PhishTank rows that are offline or not verified are not listed, matching the online/ACTIVE exports used for the other feeds; a cleaned-up compromised site should not stay blocked. ThreatFox has no status column, so all its IOCs of the export period are listed.
- **A bad download never replaces a good copy:** HTTPS only (plain HTTP only to loopback), redirects only to the same host or a CDN host the feed needs, `ETag`/`If-Modified-Since`, a minimum interval per list kept in `FEEDS_DIR/url/.LIST.state` across runs, connect/response/total timeouts of 20 s/60 s/180 s and a size cap per list. A response is accepted only if it is a complete `200` (body length matches `Content-Length`), not an HTML or JSON page, carries the provider's header where it has one, parses mostly as entries, matches the provider's own entry count where it states one (Feodo, HaGeZi), and does not shrink to empty or below half of at least 100 previous entries (a shrink is accepted when the next download is identical, so a feed that legitimately empties still works). Otherwise the last good copy is kept and the other feeds continue; `--url-mirror LIST=URL` overrides a list's source.
- **Public Suffix List:** refreshed once a day from publicsuffix.org into `FEEDS_DIR/url/public_suffix_list.dat` (only a complete list is accepted) and used for the compile; without it the embedded copy is used.
- **Why `phishing-database` is opt-in:** as of December 2026 its lists have not changed since 2026-10-02, phish.co.za answers `503` (the GitHub fallback is used), and it lists well-known legitimate sites. Looking up the Tranco top 100,000 domains (with and without `www.`) it hit 81 domains, 17 of them in the top 10,000 (`www.amazon.com` from the line `https://www.Amazon.com`, `gravatar.com`, `nflxvideo.net`, `name.com`, `mercadolibre.com.ar`, `apkpure.com`, `yotpo.com`, `getpocket.com`, `amazon.ie`, `www.microsoft365.com`, ...); the default feeds hit 3, none in the top 10,000. With the popular-domain guard below it still hits 62 (9 in the top 10,000), so enable it (`--url-feeds cert-pl,feodo,phishing-database`) only after reviewing its hits for your traffic.
- **Popular-domain guard:** the updater downloads the first `--url-popular-top` rows (default 10,000; `0` turns the guard off) of the [Majestic Million](https://majestic.com/reports/majestic-million) (CC BY 3.0, updated daily) into `FEEDS_DIR/url/popular-domains.csv` at most once a day and compiles with it as described under Local URL Lookup; see `FILE.scurl.popular-dropped.tsv` for what it dropped. The download has the same protections as the feeds; only the needed rows are read, and a copy is accepted only if its ranks run 1, 2, 3, ... and at most 5 % of its rows are not domains. Until a copy exists the database is built without the guard and every run warns. The [Tranco list](https://tranco-list.eu/) is not downloaded: it states no license of its own and its default list includes Cloudflare Radar data under CC BY-NC 4.0; a Tranco CSV you may use can be given to `scour url-compile --popular`. A larger guard drops real listings too: with the Majestic top 100,000, two CERT Polska domains (ranked about 12,000 and 18,000 there) would be dropped.
- **Feed age:** the updater records when each list's entries last changed (blank and comment lines such as a generation time do not count, so an unchanged list stays old even when it is regenerated; the first copy uses the provider's `Last-Modified` when earlier), shows it on every run and stores it in the database (`content_changed` and `stale` per feed in `/health`). It warns when a feed's entries have not changed for `--url-stale-days` days (default 14, `0` = never). Feodo is exempt: it lists the botnet C2 servers that are active now and may legitimately stay unchanged or empty for months (as of December 2026 its entries have not changed since 2026-06-30), so its age is shown but never reported as stale.
- **One run at a time:** an update holds `FEEDS_DIR/url/.lock` while it works on the URL feeds (and `FEEDS_DIR/.lock` while it works on the signature feeds); a second run on the same directory exits with a message naming the process that holds the lock, so overlapping timer and manual runs cannot interleave their state files.

```sh
scour update --url-only --url-db /var/lib/scour/urls.scurl --feeds-dir /var/lib/scour/feeds \
    --url-feeds cert-pl,feodo,urlhaus --url-reload-url http://127.0.0.1:8080/url/reload
```
`systemd/scour-url-update.service` + `.timer` run this every 5 minutes; `deploy/update-urls.sh` does the same in the Docker updater sidecar. The sidecar runs the script as `/bin/sh /scripts/update-urls.sh`, so it does not need the executable bit; run it the same way elsewhere (`sh deploy/update-urls.sh`).

### Phishing Link Check (ClamAV `.pdb` / `.wdb`)
`scour compile` loads the `.pdb` (protected domains) and `.wdb` (allowed links) lines of the CVD/CLD feeds, and standalone `.pdb`/`.wdb` files, into a section of the `.scdb`. The scanner then checks the links in mail text the way ClamAV 1.5.4 does and reports the same names on the same inputs. No URL database is needed; this is separate from the URL lookup above. scour implements it from ClamAV's documentation and from observing `clamscan` as a black box on generated and real mail, not from ClamAV's code.

- **What is checked:** mail only (`.eml`, mbox, mail inside archives, attached mail and base64-encoded `message/rfc822` parts). In each text part (`text/*` or no type) that is not an attachment and is at most 100 KiB after transfer decoding, every `<a href>` is a pair of a real address (the `href`) and a shown address (the link text, the `title` attribute, each `<img src>` inside the link); an `<img src>` inside a `<form action>` pairs with the action. HTML files, HTML attachments and `application/*` parts are not checked, as in ClamAV.
- **When it fires:** only when the real address starts with `http://`, `https://` or `ftp://` or is a bare host name (`evil.com/login`; its last label must be a top-level domain), the shown address looks like an address (a scheme, or a host whose last label is a top-level domain), and the shown host (or the pair, for regex lines) is listed in a `.pdb` line (`H:` host suffix, `R:` regex) and not allowed by a `.wdb` line (`X:` regex, `M:` host pair, `Y:` regex on the real address). Then, in this order:
  - `Heuristics.Phishing.Email.Cloaked.Null`: the real host contains `%00`;
  - `Heuristics.Phishing.Email.SSL-Spoof`: the shown address is `https://` and the real one is not (link text only, not images or titles);
  - `Heuristics.Phishing.Email.SpoofedDomain`: the domains differ (last two labels, three for `co.uk`-style country domains).
- **Unlisted domains never fire.** A link that shows `www.example.org` but leads elsewhere is not reported unless `example.org` is in a `.pdb` line; the official `daily.cvd` lists about 260 banks, payment and shopping sites.
- **Gateway-rewritten links** (Microsoft Safe Links, Proofpoint, Mimecast, ...) are compared as they are, as ClamAV does. The official `daily.wdb` allows Safe Links on `safelinks.protection.outlook.com`, Proofpoint URL Defense and Barracuda Link Protection; a mail rewritten by another gateway (Mimecast, Cisco, Symantec, Trend Micro, Safe Links for US government clouds, ...) whose text shows a listed bank is reported as `SpoofedDomain`. Unwrapping is not done for this check.
- **Detections and matches:** in `--allmatch` mode every distinct phishing name is added to the matches; otherwise a phishing name is reported only when no signature matched (signatures win, as in ClamAV), and of several phishing findings the last one counts.
- **Database lines:** every line type the documentation describes for these files (`R`, `H` in `.pdb`; `X`, `M`, `Y` in `.wdb`; optional `:MIN-MAX` functionality-level range, lines outside ClamAV 1.5.4's level are skipped). Lines that cannot be used (wrong type for the file, invalid or too costly regex) are counted per reason in the `scour compile` summary. Note that ClamAV 1.5.4 ignores `Y` lines (documented for 1.6); scour applies them.

| `--phishing` (`phishing` in `[alerts]`) | CLI (`scour scan`) | HTTP `/scan` | clamd adapter |
|---|---|---|---|
| `alert` (default) | `PATH: Heuristics.Phishing.Email.NAME FOUND`, exit code 1 | the name is in `matches`, `infected` true, plus a `phishing` object | `stream: NAME FOUND` |
| `report` | verdict unchanged; `PATH: NAME PHISHING real URL shown TEXT` lines | `phishing` object only (`count`, `findings` with `name`, `real`, `display`); verdict unchanged | replies unchanged |
| `off` | no check | no check | no check |

`--alert-phishing-ssl` (`phishing_ssl`, `?alert_phishing_ssl=1`) and `--alert-phishing-cloak` (`phishing_cloak`, `?alert_phishing_cloak=1`) report `SSL-Spoof` and `Cloaked.Null` for every link, listed or not, like ClamAV's options of the same name; both are off by default. `alert` is the default because ClamAV reports these names by default (`PhishingScanURLs yes`), so a scour server returns the same verdicts as `clamd` with the same database; set `phishing = "report"` to keep the evidence without blocking. The `.scdb` format version is 11; older files must be recompiled.

### File Heuristics (scored behaviour signals)
Signatures catch known samples; a new malicious document or dropper usually still *behaves* in recognisable ways. scour turns what it already decodes (VBA source, `.lnk` string data, PDF objects, OOXML parts, BIFF8 workbook records, archive member and mail attachment names, PE headers, scripts) into **named, weighted signals** and adds them up to a **score per scanned file**. At score **10** or more the file is reported as suspicious under `Suspicious.FAMILY.SIGNAL`, the family and name of its strongest signal (`Suspicious.Macro.AutoExecShell`); the prefix is scour's own and cannot be mistaken for a ClamAV name (`Heuristics.*`). The logic lives in `src/heur/`; the engine only announces objects, member names, encrypted archives, shortcuts and PDF actions to it.

**Combining rule.** Every signal counts once per scanned file, whichever object inside it fired first (that occurrence and its object path are shown), and the score is the sum of the weights of the distinct signals. Behaviours that matter only together are **combination signals** evaluated within one scope: a VBA project (all modules of one OLE2 storage), a container (archive, disk image, mail), a script, a shortcut, a PDF. The PE header signals together add at most **9**: they describe packing, not intent, so a packed installer never reaches the threshold on its headers alone.

| Weight | Signal | Fires when |
|---|---|---|
| 2 | `vba-autorun` | a macro procedure runs by itself: AutoOpen, AutoExec, AutoClose, AutoNew, AutoExit, Auto_Open, Auto_Close, Document_Open/Close/New, Workbook_Open/Activate/BeforeClose, `*_Layout`/`*_Painted` ActiveX events |
| 4 | `vba-exec` | Shell (a call, not `obj.Shell`, not inside a string), WScript.Shell, Shell.Application, ShellExecute, CreateProcess, WMI Win32_Process/winmgmts, powershell, pwsh, mshta, rundll32, regsvr32, cmd.exe, cmd /c, wscript.exe, cscript.exe, certutil, bitsadmin, schtasks, MacScript, AppleScriptTask |
| 3 | `vba-download` | URLDownloadToFile, DownloadFile, Start-BitsTransfer, bitsadmin, XMLHTTP, WinHttp, InternetOpenUrl, InternetReadFile, Net.WebClient, DownloadString, Invoke-WebRequest |
| 2 | `vba-write-file` | ADODB.Stream, SaveToFile, `Put #`, `Open ... For Binary` (not `Access Read`) |
| 4 | `vba-api` | VirtualAlloc(Ex), VirtualProtect, CreateThread, CreateRemoteThread, RtlMoveMemory, WriteProcessMemory, NtAllocateVirtualMemory, CallWindowProc, EnumSystemLocales, QueueUserAPC |
| 1 | `vba-createobject` | CreateObject, GetObject |
| 2 | `vba-chr` | 20 or more Chr/ChrW/ChrB calls in the project |
| 2 | `vba-long-literal` | a literal (concatenated pieces joined) with 200+ base64/hex characters in a row |
| 2 | `vba-obfuscation` | StrReverse, CallByName |
| 6 | `vba-autorun-exec` | combination: auto-run + process start in one project |
| 6 | `vba-autorun-download` | combination: auto-run + a download to a file (URLDownloadToFile, or a download plus a binary write) |
| 6 | `vba-autorun-api` | combination: auto-run + in-memory code API |
| 4 | `vba-download-exec` | combination: download + process start |
| 3 / 3 / 5 | `xlm-macro-sheet` / `xlm-hidden` / `xlm-very-hidden` | an Excel 4.0 macro sheet (BIFF8 BoundSheet8 type macro, OOXML `xl/macrosheets/`); hidden / very hidden (OOXML: mapped through the macro-sheet relationships) |
| 4 / 4 | `xlm-auto-open` / `xlm-exec` | an Auto_Open defined name; EXEC, CALL, REGISTER, FORMULA.FILL in OOXML macro-sheet formulas, EXEC/CALL/REGISTER tokens in BIFF8 macro-sheet formulas |
| 8 / 4 | `dde-auto` / `dde-field` | a Word DDEAUTO / DDE field (`w:instrText` pieces joined, `w:fldSimple`, or the `WordDocument` text after a field begin) |
| 6 | `dde-formula` | a CSV or text cell `=PROGRAM\|'ARGS'!CELL` (also `+`, `-`, `@`) |
| 4 | `dde-command` | the DDE field or formula names cmd, powershell, mshta, wscript, cscript, rundll32, regsvr32, certutil, ... |
| 4 / 4 | `lnk-interpreter` / `lnk-lolbin` | the shortcut target or arguments name a command interpreter or script host / a system binary used to proxy execution (rundll32, regsvr32, msiexec, certutil, bitsadmin, wmic, curl, ...) |
| 6 / 6 | `lnk-encoded-args` / `lnk-download` | `-enc`/`-EncodedCommand` (any prefix) with base64, FromBase64String / DownloadString, Invoke-WebRequest, iwr, Net.WebClient, Start-BitsTransfer, a URL, ... in the arguments |
| 3 / 3 / 5 | `lnk-long-args` / `lnk-doc-disguise` / `lnk-padding` | arguments of 260+ characters / icon or description poses as a document while an interpreter runs / 32+ leading or 64+ consecutive blanks in the arguments |
| 6 / 8 / 5 | `name-double-ext` / `name-rtlo` / `name-space-padding` | a member or attachment name: document or media extension before an executable or script one (`invoice.pdf.exe`) / U+202E / 5+ blanks before the extension |
| 6 | `mail-executable` | a mail carries an executable or script, attached or as a member of an attached archive |
| 7 | `mail-password-archive` | a mail carries an encrypted archive and its text gives a password next to a short token |
| 5 / 3 | `container-lnk-exe` / `image-lnk` | an archive or disk image holds a shortcut and an executable or DLL / an ISO 9660 image holds a shortcut |
| 4 / 2 / 3 / 3 / 4 / 2 | `pe-ep-outside` / `pe-ep-last-section` / `pe-packer-section` / `pe-wx-section` / `pe-packed-entry` / `pe-virtual-code` | entry point outside every section / in the last of several / a packer section name (UPX0, .aspack, .MPRESS1, .themida, .vmp0, ...) / a writable and executable section / entry section entropy 7.2+ with an import directory of 40 bytes or less / an executable section with no file data and 64 KiB+ in memory (sum capped at 9) |
| 6 / 2 | `pdf-openaction-js` / `pdf-aa-js` | the open action (inline, or the referenced object) runs JavaScript / additional actions plus JavaScript (common in forms) |
| 5 / 6 / 4 | `pdf-launch` / `pdf-launch-command` / `pdf-js-embedded-file` | a launch action / one naming an interpreter or an executable / JavaScript plus an embedded file |
| 5 / 4 / 4 | `script-exec` / `script-download` / `script-download-exec` | WScript.Shell or Shell.Application with Run/Exec/ShellExecute, or Invoke-Expression/IEX / MSXML2.XMLHTTP, Microsoft.XMLHTTP, WinHttpRequest, ADODB.Stream, Net.WebClient, DownloadString, Invoke-WebRequest / both in one script |
| 4 / 3 / 2 | `script-eval-decode` / `script-eval-exec` / `script-hta` | eval or new Function with unescape, atob, fromCharCode or decodeURIComponent and 2,000+ base64 characters or 200+ escapes in a row / that plus a process start / an HTML application |
| 3 / 2 / 6 | `html-blob-download` / `html-large-literal` / `html-smuggling` | a Blob saved from script (createObjectURL or msSaveOrOpenBlob, plus a download attribute) / with 8,192+ encoded characters in a row that make up at least a third of the page / plus a byte decode (atob, Uint8Array, charCodeAt): HTML smuggling |

`scour scan --explain-heuristics FILE...` prints every signal of each file with weight, object path, detail and meaning, whatever the score.

| `--file-heuristics` (`file_heuristics` in `scour.toml`) | CLI (`scour scan`) | HTTP `/scan` | clamd adapter |
|---|---|---|---|
| `off` | nothing computed | no `heuristics` object | – |
| `report` (default) | `PATH: Suspicious.FAMILY.SIGNAL SUSPICIOUS (score N >= 10: signal +W [object]: detail; ...)` for a suspicious file, on standard error (standard output keeps exactly the `PATH: OK` / `PATH: NAME FOUND` lines that scripts parse); verdict, exit status and `Infected files` unchanged; `Files with suspicious behaviour` in the summary | `heuristics`: `policy`, `score`, `threshold`, `suspicious`, `name`, `signals` (`id`, `family`, `weight`, `detail`, `object`); `alert_heur=1` or `policy=strict` raises the request to alert | not computed |
| `alert` | the name counts like a heuristic detection (`FOUND` on standard output, exit status 1) when no signature matched, or always with `--allmatch`; the `SUSPICIOUS` line as in report | added to `matches` the same way | `stream: Suspicious.FAMILY.SIGNAL FOUND` |

As with URL findings, a heuristic name never replaces a signature result, and the scan stops at the first signature match as before (first-match mode), so a detected file may show fewer signals. Existing signals (`signals` in the JSON) and the `--alert-macros`, `--alert-lnk`, `--alert-pdf-js` options are unchanged.

**What was measured, and what was not.** Weights and the threshold were set on clean files only: 22,189 files (the tika, cpython and ClamAV source corpora, and every PE, office, PDF, shortcut, HTML/SVG, script, mail and archive file under `/usr`): 19,067 scripts, 1,543 HTML/SVG, 419 archives, 300 office documents, 160 mails, 32 PE files, 4 PDFs, 664 others; no shortcuts. Seven score above 0, one reaches the threshold: ClamAV's `pdf-stats-test.pdf`, a constructed test file whose open action runs JavaScript, with a launch action for `dummy.exe` and an embedded file (score 21). The others: the Go trace viewer (`html-blob-download`, `script-eval-decode`: 7), four scripts with an XMLHTTP fallback or a Maven wrapper download (`script-download`: 4), the WireGuard key generator page (`html-blob-download`: 3). The clean set is small where it matters most: its office documents with macros are six trivial formatting macros, there are 32 PE files and 4 PDFs. **The detection rate on real malware is not measured**: there is no malware corpus here. Every signal was shown on constructed files with harmless payloads (a macro running `calc.exe`, a shortcut to `powershell -enc` of `Write-Output`, an ISO with a shortcut and a DLL, ...), together with near misses (auto-run without an action, `Shell` in a comment or string, a hidden worksheet, a CSV export Blob, a password zip of documents, a packed PE alone). Measuring both properly needs a labelled malicious set (recent malicious documents, shortcuts, disk images, HTML attachments from mail traps or a sample exchange) and a much larger clean set of real office documents with business macros, signed installers and packed games.

**Not reached.** XLSB macro-sheet formulas; BIFF8 command equivalents such as FORMULA.FILL; formulas written at run time; RFC 2047 encoded attachment names; the ISO 9660 hidden flag; PDF names written with `#xx` escapes and open actions inside object streams given by reference; the name of the scanned file itself (only member and attachment names are seen); obfuscation that splits keywords other than by joining string literals.

### File Similarity Hashes

`scour hash` prints, for each file, the SHA-256, the MD5 and three similarity hashes, each
computed exactly as the usual reference tool does:

| Hash | Value | Reference | Agreement (simgate, 28,433 files) |
|---|---|---|---|
| PE import hash | `MD5:LENGTH`: MD5 of the comma-joined `dll.function` list (lower case, `.dll`/`.ocx`/`.sys` cut, ordinals of `ws2_32`/`wsock32`/`oleaut32` resolved to names, others `ordN`) and the length of that list | ClamAV 1.5.4 `sigtool --imp` | all 2,379 hashes identical; on 5 truncated PEs scour gives a hash where `sigtool` gives none (below) |
| TLSH | `T1` + 70 hex digits (128 buckets, 1-byte checksum, window 5); files under 50 bytes or with too little variety have none | tlsh-tools 4.12 `tlsh -f` | all identical |
| ssdeep | `BLOCKSIZE:PART1:PART2` | ssdeep 2.14 | all identical |

Pair comparisons agree as well: 5,974 TLSH distances (`tlsh -c A -d B`) and 6,046 ssdeep
scores (`ssdeep -a -x`), all identical. The 5 import-hash differences are PEs truncated
inside a section that holds import names: `sigtool` gives no hash, scour hashes the imports
that are still readable.

```sh
scour hash [--json] [--max-file-size N] FILE...     # PATH: sha256|md5|imphash|tlsh|ssdeep VALUE
scour hash --compare A B                            # TLSH distance and ssdeep score of two digests or files
scour hash --compare - < pairs.tsv                  # A<TAB>B per line, prints A<TAB>B<TAB>score
scour scan --db sigs.scdb --hashes PATH...          # adds PATH: HASHES sha256 .. md5 .. imphash .. tlsh .. ssdeep ..
curl --data-binary @file 'http://127.0.0.1:8080/scan?hashes=1'   # adds "hashes" to the JSON
```

The hashes are computed for the top-level file only and only when asked for: without
`--hashes`, `hashes=1` or a similarity database a scan does exactly what it did before.

#### Similarity database

```sh
scour sim-compile -o /var/lib/scour/known.scsim [--exclude FILE] [--no-default-exclude] \
    bazaar:malwarebazaar-csv:full.csv team:imphash:imphashes.txt team:tlsh:tlsh.txt
scour sim-compile --list-defaults      # the built-in exclusions
```

Each argument is `NAME:FORMAT:FILE`; `NAME` is the list name shown with every match. Lines
starting with `#` and empty lines are ignored; malformed lines are counted and skipped.

| Format | Line | Label |
|---|---|---|
| `imphash` | `MD5:SIZE [label]` or `MD5 [label]` (without a size any size matches) | rest of the line |
| `clamav-imp` | `MD5:SIZE:Name` (ClamAV `.imp` lines, as `sigtool --imp` prints them) | Name |
| `tlsh` | `T1...` (72 characters, or the 70 hex digits without `T1`) `[label]` | rest of the line |
| `ssdeep` | `BLOCKSIZE:PART1:PART2 [label]`, or ssdeep's own output `DIGEST,"path"` | rest of the line, or the file name |
| `malwarebazaar-csv` | the MalwareBazaar CSV export (full or recent) | `signature`, else `file_name` |

`malwarebazaar-csv` reads the column names from the header line containing `sha256_hash`
(commented or not); without one it assumes the export's order `first_seen_utc, sha256_hash,
md5_hash, sha1_hash, reporter, file_name, file_type_guess, mime_type, signature, clamav,
vtpercent, imphash, ssdeep, tlsh`. It uses `sha256_hash` (shown as the sample), `signature`
or `file_name` (label), and the `imphash`, `tlsh` and `ssdeep` columns; `n/a` and empty
cells are skipped. Labels are cut to letters, digits and `._-`.

Values that say nothing about a file are never listed: by default the empty import table
(`d41d8cd98f00b204e9800998ecf8427e`) and the .NET stubs (`mscoree._CorExeMain`
`f34d5f2d4577ed6d9ceec516c1f5a744`, `mscoree._CorDllMain` `dae02f32a21e03ce65412f6e56942daa`,
checked with `sigtool --imp`). `--exclude FILE` adds values (one per line: import hash with
or without size, TLSH digest or ssdeep digest); `--no-default-exclude` drops the built-in ones.

The database is its own memory-mapped file (`SCOURSIM`, version 1, BLAKE3 checksum over
header and body, every record validated at load), written to a temporary file and renamed
into place. `scour serve` reloads it when it changes, like the URL database.

#### Matching

```sh
scour scan --db sigs.scdb --sim-db known.scsim [--sim-policy report|alert|off] \
    [--sim-budget 0.001] [--sim-tlsh-max N] [--sim-ssdeep-min N] PATH...
scour serve --db sigs.scdb --sim-db known.scsim ...   # or sim_db / sim_policy / sim_budget / sim_tlsh_max / sim_ssdeep_min in scour.toml
```

The top-level file and every PE object found inside it (archives, documents, installers;
at most 64 objects per file) are compared: the import hash (PE only) exactly, MD5 and size;
TLSH by distance, length included; ssdeep by score. Only hash kinds present in the database
are computed, nothing at all with the policy `off`, and `--hashes` reuses what the check
computed. ssdeep digests whose first part is shorter than 7 characters after run elimination
(tiny or uniform data) never match and are not listed.

The thresholds follow the list size. `sim_budget` (default 0.001) is the number of false
matches per compared object and hash kind you accept on average; at load scour takes the
largest TLSH distance (at most 40) and the smallest ssdeep score (at least 70) whose
measured rate of unrelated matches (below) times the number of listed digests stays within
it. `--sim-tlsh-max` / `--sim-ssdeep-min` (`sim_tlsh_max` / `sim_ssdeep_min`) set a threshold
instead. The thresholds in effect and the false matches they imply are printed at load
(`Similarity database: ... TLSH distance <= 28 (from budget, expected 9.3e-4 false matches
per object) ...`) and included in the JSON. A match is reported as a named indicator:

```
upload.exe: Sim.Tlsh.AgentTesla SIMILAR T1A7D3... (tlsh distance 25, listed T1A7C3..., list bazaar, sample 3f5a..., object 0)
upload.zip: Sim.Imphash.Formbook SIMILAR 1fdd...:1031 (import hash, listed 1fdd...:1031, list team, object 1 (depth 1, 271227 bytes))
```

and in `/scan` JSON as `"similarity": {"policy", "tlsh_max", "tlsh_from", "ssdeep_min",
"ssdeep_from", "budget", "expected_false_matches": {"tlsh", "ssdeep"}, "objects",
"names", "findings": [{"name", "kind", "list", "label", "sample", "listed", "value",
"distance"|"score", "object", "depth", "object_size"}], "more_findings", "limited"}`.

`sim_policy` decides what a match does:

- `report` (default): lines and JSON only. **A match never changes the verdict, the
  detections or the exit status.** Per HTTP request `alert_sim=1` or `policy=strict` raises
  it to `alert`.
- `alert`: the `Sim.*` names count as detections (`FOUND`, exit status 1, clamd `FOUND`),
  like heuristic names: added when nothing else matched, or all of them with `--allmatch`.
- `off`: no comparison; identical to running without `--sim-db`.

A match is evidence that two files are related, not proof that the scanned file is
malicious. Files built with the same compiler and runtime, from the same template, by the
same installer or packer, or from the same open-source code are similar too: two small
unrelated mingw programs in simgate are 25 apart, and an empty or .NET import table is
shared by countless clean files. Treat matches as leads for review.

#### Index and speed

Import hashes are sorted and found by binary search. TLSH entries are grouped by their
header (length byte and the two quartile ratios, 65,536 buckets); a query visits only the
buckets whose header cost alone stays within the threshold and computes the full distance
there with 128-bit bit planes. ssdeep entries are indexed by every 7-character substring of
both parts (keyed with the block size) plus the whole first part; a candidate needs a shared
7-character substring anyway, so the index finds every match the full comparison would.
Work per query is bounded (20,000 ssdeep candidates, 64 hits per hash, 20 findings per file).

Measured on the build host (8-core VM under load from other jobs, single thread, best of
several runs):

| | Cost |
|---|---|
| TLSH | 5.0 ms/MiB (tlsh-tools 4.12 on the same data: 5.4 to 6.8 ms/MiB) |
| ssdeep | 6.7 to 7.2 ms/MiB (ssdeep 2.14: 5.7 to 5.8 ms/MiB) |
| import hash | a few µs per PE file |
| scan of the clean corpora (1,613 files, 145 MiB), no similarity database | 3.1 to 3.4 s CPU |
| same with a small database (all three hash kinds) | 5.1 s: the hashes cost about 12 ms/MiB |
| same with a 1-million-entry database | 6.2 s: 0.54 s loading and validating, the rest lookups |

The 1-million-entry database (synthetic MalwareBazaar rows: 1 million samples, each with an
import hash, a TLSH and an ssdeep digest; headers drawn from real digests, so buckets are as
crowded as with real data) is 443 MiB, of which the ssdeep substring index is about half;
it compiles in 19 s with 2.2 GB peak memory and is read completely once at load (checksum
and record validation), so its pages count as file-backed memory of the process.

#### Thresholds and how they were measured

Unrelated pairs: all pairs of 136,030 clean files (everything under `/usr` except `/usr/src`
and `/usr/local`, plus the tika, cpython and clamav corpora) that come from different
upstream families (the Debian source package that owns the file, with version and
cross-build suffixes removed; the corpus; the directory for files no package owns), have
different names and different contents: 8.7 billion TLSH and 9.0 billion ssdeep comparisons.

| TLSH distance ≤ | 5 | 10 | 15 | 20 | 25 | 30 | 35 | 40 | 45 | 50 | 55 | 60 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| pairs | 5 | 11 | 23 | 39 | 65 | 95 | 144 | 242 | 535 | 1,450 | 4,012 | 9,452 |
| rate | 5.7e-10 | 1.3e-9 | 2.6e-9 | 4.5e-9 | 7.4e-9 | 1.1e-8 | 1.6e-8 | 2.8e-8 | 6.1e-8 | 1.7e-7 | 4.6e-7 | 1.1e-6 |

No pair is at distance 0.

| ssdeep score ≥ | 100 | 90 | 80 | 70 | 60 | 50 | 40 | 30 |
|---|---|---|---|---|---|---|---|---|
| pairs | 0 | 51 | 800 | 3,543 | 7,367 | 17,987 | 66,091 | 154,804 |
| rate | – | 5.7e-9 | 8.9e-8 | 4.0e-7 | 8.2e-7 | 2.0e-6 | 7.4e-6 | 1.7e-5 |

Both on the same pair (TLSH ≤ d and ssdeep ≥ s, pairs out of 8.7 billion):

| | s ≥ 90 | 80 | 70 | 60 | 50 |
|---|---|---|---|---|---|
| d ≤ 10 | 7 | 8 | 8 | 10 | 10 |
| d ≤ 20 | 12 | 18 | 21 | 23 | 24 |
| d ≤ 30 | 14 | 27 | 32 | 36 | 39 |
| d ≤ 40 | 16 | 55 | 65 | 71 | 76 |
| d ≤ 50 | 18 | 144 | 188 | 208 | 224 |
| d ≤ 60 | 21 | 238 | 376 | 427 | 466 |

The closest "unrelated" pairs are relatives the grouping did not catch, not chance
collisions. Grouping by source package alone counts 2.6 times as many TLSH pairs at ≤ 40,
nearly all the same upstream code shipped twice (libstdc++ headers in `gcc-15` and
`gcc-mingw-w64`, linker scripts in `binutils` and `binutils-mingw-w64`, `llvm-toolchain-18`
and `-21`, GTK 2 and 3 modules), and tiny metadata files containing only a line break at
ssdeep 100 (hence the 7-character rule). What remains are copies and templates: version
files generated from one setuptools-scm template, vendored copies (`setuptools/_vendor/wheel`
and `wheel`), JSON schemas copied between two projects, CMake-generated
`*-config-version.cmake` files, small npm modules copied into others, and a `.py` file next
to its own `.pyc`. Every pair at TLSH ≤ 10 is such a copy. Requiring both hashes to agree
keeps 65 of the 242 pairs at TLSH ≤ 40, because both hashes agree on copied content: no
better than TLSH ≤ 25 alone, which keeps far more related pairs (ssdeep misses most binary
versions). So scour does not use the joint condition.

Related pairs (683), share matched by either hash at the thresholds in effect:

| Related by | Pairs | 10,000 listed digests: TLSH ≤ 40, ssdeep ≥ 80 | 100,000: TLSH ≤ 28, ssdeep ≥ 87 | 1,000,000: TLSH ≤ 8, ssdeep ≥ 97 |
|---|---|---|---|---|
| versions of a binary (Rust 1.88/1.95/1.97/nightly, CPython 3.12/3.13) | 62 | 58% | 32% | 19% |
| versions of a source file (CPython 3.12/3.13 library, two pip releases) | 498 | 60% | 52% | 30% |
| same document saved twice (LibreOffice: docx, odt, pdf) | 15 | 100% | 73% | 33% |
| 1 to 8,192 scattered bytes changed (PE, text) | 22 | 90% | 86% | 77% |
| 1 KB to 50 KB appended | 6 | 83% | 83% | 66% |
| recompressed (gzip and zip, deflate level 1 and 9) | 80 | 0% | 0% | 0% |

Expected false matches per object at these sizes: TLSH 2.8e-4, 9.3e-4 and 8.0e-4; ssdeep
8.9e-4, 7.5e-4 and 8.9e-4 (each kind has the budget; import hashes are exact and not
counted). Large lists buy coverage of many families at the price of near-copy matching only.

**The limit of this measurement.** Clean-against-clean pairs do not model how similar a
clean file is to malware that shares a runtime, installer stub or packer with it
(PyInstaller, NSIS, Go, UPX): two such files can be close because of the shared part alone.
Only a measurement of clean files against a real feed list can settle the defaults; the
MalwareBazaar export needs an abuse.ch account key, so it has not been made. Until then,
treat the budget as a lower bound on false matches against real lists.

Import hashes among clean files: the 84 distinct clean PE files on the build host with an
import table have 71 distinct import hashes; 13 hashes are shared by two files, each pair
two builds of the same program (pip/distlib and setuptools launchers from two Python
installations, two esbuild binaries, two Bun-compiled executables). No hash is shared by
unrelated programs in this (small) set; the built-in exclusions cover the generic values,
and `--exclude` takes more.

### Delta Result Cache (after signature updates)

Off by default. A reload of the signature database normally empties the result cache, so every
file seen before is scanned again in full against about 3.6 million signatures, although a daily
update adds a few hundred to a few thousand. With the delta cache a result that was **clean**
under the previous database is checked only against what the update added.

```bash
# the updater writes sigs.scdb.delta (from the previous inputs, indexed in sigs.scdb.inputs) before
# it replaces sigs.scdb; the first run with --delta only writes the index
scour update --delta -o /var/lib/scour/sigs.scdb --reload-url http://127.0.0.1:8080/reload
scour serve --delta-cache --db /var/lib/scour/sigs.scdb ...      # or delta_cache = true in [server]
# by hand: the delta from the inputs OLD to NEW (exit status 3 and no file where it is refused)
scour compile -o sigs.scdb.delta --delta-from old/main.cvd --delta-from old/daily.cvd new/main.cvd new/daily.cvd
```

**What happens on a reload.** If `DB.delta` exists, leads from the loaded database to the new one
(both carry a content identifier: BLAKE3 of the scour version, the compile options and every input
file; the delta records both and a checksum of itself) and is intact, the server keeps the cached
results that are clean **all-match** reports (`allmatch=1`) and marks them one database behind;
every other entry is dropped (detections, first-match results, and entries still waiting from an
earlier update: only one step back). When such an entry is hit, the uploaded content is scanned
through the normal scan path (same decoders, limits, policies, heuristics, URL, phishing and
similarity checks) with the delta database; the answer is returned and cached under the new
database. It carries `"cached":false,"delta_scan":true`; `/stats` adds `cache_delta_hits` and
`delta_loaded`, `/metrics` adds `scour_cache_delta_hits_total` (only with the setting on; with it
off answers, statistics and costs are as before). A delta that is missing, leads elsewhere, is
truncated or corrupt is not used: the cache is cleared as before. A delta database is refused as
a main database (`serve --db`, `scan --db`).

**What a delta holds.** Compiled by the normal compiler: everything that shapes how a file is
scanned, whole, from the new inputs (file type rules `.ftm`, ignore lists `.ign`/`.ign2`, allow
lists `.fp`/`.sfp`, icon groups `.idb`, phishing lists `.pdb`/`.wdb`), and of the detection
signatures (`.hdb .hsb .mdb .msb .ndb .ldb .cdb`, the PUA forms, hash feeds) only the lines that
the previous inputs did not hold in identical form (a changed line counts as new, a removed one is
left out), and every YARA file that is new or changed, whole (rules refer to other rules of their
file).

**When no delta is written** (the cache is then cleared on reload, as without the setting):

| Change | Why it can turn a clean file into a detection without a new signature |
|---|---|
| scour version or compile options (`--include-pua`, `--skip-yara-indicators`, `--ignore-sig`) | the same inputs may compile to other signatures, or an ignored one may come back |
| an entry removed from `.ign` / `.ign2` | an old, unchanged signature becomes active again; the delta would not hold it |
| an entry removed from `.fp` / `.sfp` | an old signature's detection is no longer suppressed |
| `.ftm` changed | file types decide which buffers exist (HTML normalisation, text normalisation, mail parsing, targets), so old signatures meet new buffers |
| `.idb` changed (also additions) | logical signatures refer to icon groups; an old one may match a new icon |
| `.cfg` changed | engine configuration; scour does not read it today, refused so that this stays true if it ever does |
| any other kind (`.crb`, `.pwdb`, `.gdb`, `.cbc`, ...) present or changed | not analysed (scour does not read them today); refused rather than assumed harmless |

Additions to ignore and allow lists are harmless (they only remove detections) and go into the
delta whole. Changed phishing lists need no refusal: they decide only the phishing findings of
mail, and a delta scan computes them from the whole new lists. `.info` and `COPYING` are not read.

**Why a delta scan answers as a full scan would, for a file that was clean.** In an all-match scan
the objects and buffers that are scanned (types, decoders, unpacking, normalisation, limits) do not
depend on which signatures match: matches end a scan early only in first-match mode, and the
allow-list step removes matches without changing what is scanned. They depend on the database only
through the file type rules, which are identical in the delta, and through optimisations that skip
work no signature could use. Detections are then a function of that object tree and of the active
signatures; the old active set reported nothing on the tree, the new active set is contained in old
plus delta (removed signatures only shrink it; ignore entries were not removed), so every new
detection comes from a delta signature, which the delta scan evaluates on the same buffers; the
allow lists of the delta are the new ones, which only remove detections, as in the full scan. Icon
groups are identical; phishing, URL, similarity and heuristics results do not depend on signatures
and are computed again. What was checked where the engine looks at database content:
`has_patterns_for` (targets without patterns, normalised text and HTML buffers that only signatures
read), `has_cdbs`, `has_fuzzy_imgs` (the image fuzzy hash is decoded only for matching), hash tables
(digests are computed only when a table wants the size; the allow-list check computes its own),
`fallback_ldbs`, the pairing of targets per pass, per-buffer verification budgets and memo tables
(per signature), and the image decode budget (it waits, it does not skip). None changes which
objects are unpacked or which buffers exist. First-match results are not kept: there a signature
match inside an allow-listed object stops that object's scan before the allow list removes the
match, so the old scan may have visited fewer objects than a delta scan would (limits, URL and
heuristics results can then differ).

The equivalence is checked by a permanent gate (old/new pairs from the official databases with 1%,
10%, 50% and 0.1% of the lines new, all content signatures new, only hash signatures new, grown
phishing and allow lists, YARA rules added and changed, and the refused cases above; about 19,600
sample and clean files; command line and `scour serve` end to end).

Measured on the official databases with 0.1% of the detection lines new (one server thread, best
of 7 alternating runs, on the tika, cpython and clamav corpora, 1,613 files): the measured pass
after the reload took 1.16 s of CPU with the delta cache against 3.02 s for a full scan (0.39).
By file type: mail 0.17, onenote 0.19, ole2 and Office documents 0.33-0.37, binary 0.35, zip 0.42,
html 0.55, text 0.58. What remains is mostly unpacking and file-type work, which a delta scan
repeats. The delta was 1.4 MiB next to a 272 MiB database; `scour update --delta` took about 5 s
longer than without (21 s against 15 s, same peak memory of about 580 MB, the full database is
byte for byte the same) and keeps a 58 MB `sigs.scdb.inputs` index next to the database. The
server's anonymous memory was about 1.5 MB higher with the delta loaded (34.7 against 33.3 MB;
the delta file itself is mapped, cache entries are no larger than before). The cache helps only long-running servers that scan the same content
again after an update with `allmatch=1`: short-lived containers, clamd-protocol and agent scans
(first-match) and content not seen before gain nothing.

### Intentionally Out of Scope
- ClamAV `bytecode.cvd`
- Legacy PE executable packers beyond UPX/NSIS (ASPack/FSG/MEW/InstallShield/AutoIt/etc.), ARJ, Quantum-compressed CAB folders, Symbian SIS
- Certificate trust DBs (`.crb`) and 5 PCRE2-only `\K`/verb rules

## Security & Sandboxing

- **Memory-safe Rust** across every parser with checked arithmetic, decompression caps, image allocation caps (`16384×16384` / 64 MiB), FAT/MiniFAT & PE `.rsrc` cycle guards, O(N) wildcard verification, and ReDoS-safe regex evaluation.
- **Unconditional Linux Landlock self-sandbox (`--sandbox=auto|strict|off`):** applied after opening `.scdb` and binding listeners (inherited by all threads). Because `scour serve` never scans arbitrary host paths, Landlock ABI v1–v8 always enforces a read-only DB / no-exec `--tmpdir` allowlist, **blocks 100% of outbound TCP `connect()` and new `bind()`**, and scopes abstract Unix sockets & signals.
- **3-tier locked-down Docker deployments (`deploy/`):** ~13 MiB `FROM scratch` image (zero shell, non-root `65532`):
  - **Tier 1 Standard:** `deploy/docker-compose.tier1-standard.yml`
  - **Tier 2 Strict Seccomp + `--internal` network:** `deploy/seccomp-scour.json` + `deploy/docker-compose.tier2-strict.yml`
  - **Tier 3 Air-Gapped (`--network=none`, 64 MiB RAM, full JSON HTTP over Unix socket):** `deploy/docker-compose.tier3-airgap.yml`
  - **Turnkey updater sidecars:** `deploy/docker-compose.updater.yml` + `deploy/update-sigs.sh` (keeps `freshclam` + `scour compile` separate from the zero-egress scanner) and `deploy/update-urls.sh` (URL feeds every 5 minutes into `urls.scurl`, which the scanner reloads on change; run with `sh`, no executable bit needed)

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
scour scan --db sigs.scdb [--threads N] [--allmatch] [--alert-macros] [--url-db urls.scurl [--url-policy report|alert|off] [--url-heuristics report|alert|off]] FILE_OR_DIR...

#    Exit status as clamscan: 0 nothing found, 1 at least one detection, 2 nothing found but a path could
#    not be read or scanned (`PATH: reason ERROR`, counted as `Total errors` in the summary).
#    File heuristics (report only by default): scour scan --db sigs.scdb --explain-heuristics suspicious.docm
#    Unpacker debugging: SCOUR_TRACE=1 scour scan ... prints one line per scanned object on stderr
#    (`TRACE obj|part|member depth=D kind=K size=N sha256=H`; `part` = disk image partition, scanned raw,
#    `member` = another object a disk image yields).
#    Similarity hashes, and matching against known-bad import hashes / TLSH / ssdeep (report only by default):
scour hash --json suspicious.exe
scour sim-compile -o known.scsim bazaar:malwarebazaar-csv:full.csv
scour scan --db sigs.scdb --sim-db known.scsim [--sim-policy report|alert|off] [--hashes] PATH...

# 6. Built-in multi-feed updater (ClamAV, ESET malware-ioc, YARA-Forge Core, Sanesecurity, AmnestyTech, MalwareBazaar):
scour update --list-feeds
scour update --feeds clamav,eset,yara-forge --feeds-dir /var/lib/scour/feeds \
    -o /var/lib/scour/sigs.scdb --reload-url http://127.0.0.1:8080/reload
#    URL blocklist feeds only (CERT Polska and Feodo by default), e.g. every 5 minutes:
scour update --url-only --url-db /var/lib/scour/urls.scurl --feeds-dir /var/lib/scour/feeds

# 7. Server / Desktop privilege-separated endpoint agent (real-time watcher + XOR quarantine vault + local Control API):
#    Spawns a Landlock-sandboxed `scour serve` worker automatically; never parses files in the host agent!
scour agent --db /var/lib/scour/sigs.scdb --watch ~/Downloads --listen 127.0.0.1:8081

# 8. Content Disarm & Reconstruction (CDR), AI Prompt Shield, Embedded Byte-CNN, Micro-Emu, Vault Shield & Attack Graph:
curl -H "X-API-Key: $SCOUR_API_KEY" --data-binary @upload.pdf "http://127.0.0.1:8080/sanitize?strict=1" -o clean.pdf
curl -H "X-API-Key: $SCOUR_API_KEY" --data-binary @doc.pdf "http://127.0.0.1:8080/scan?alert_prompt_injection=1"
scour sanitize -o clean.pdf --strict upload.pdf
scour byte-cnn /usr/bin/ls                              # built-in 71.3 KiB Int8 MalConv-Nano Byte-CNN
scour emu suspect.bin                                   # pure-Rust zero-OS-exec x86_64 decrypt-loop emulator
scour shield --profile vault -- firefox                 # kernel Landlock blocks ~/.ssh, ~/.aws, ~/.gnupg, autostart
scour netgraph                                          # live Process <-> Network Attack Graph & eBPF/BTF probe
scour ai-model list                                     # strictly optional local GGUF incident explainers
```

> **Container deployments stay minimal:** `deploy/Dockerfile` builds with `--no-default-features`, omitting the `endpoint` feature (`ureq`/`notify`/`scour update`/`scour agent`) so the air-gapped `FROM scratch` image keeps its ~13 MiB size and zero-host-FS Landlock guarantees.

## How It Stays Fast With Tiny RAM

The Compose profiles use a disk-backed Docker volume for large uploads and reserve up to 200 MiB across active spill files. Fixed-length uploads above 4 MiB go directly to disk. Chunked uploads spill when they cross that threshold. HTTP clients receive `503` when temporary capacity is exhausted and can retry after other scans finish. The daemon settings are `--spill-max` and `--tmpdir`.

`--image-work-memory` controls concurrent fuzzy-image decodes using an estimate based on image dimensions and decoder output size. An image larger than the budget runs alone. The estimate covers image work only. Allow additional container memory for the database working set, uploads, decompression and the result cache.

Two opt-in settings trade detections for CPU and memory. Both are off by default and apply to `scour scan` and `scour serve`:

- `--image-max-pixels N` (`image_max_pixels` in `[server]`) skips the fuzzy image hash for images with more than N pixels, before any decoding. Decoding and resizing a large photo for the `fuzzy_img#` signatures dominates its scan time and peak memory. With the cap set, those signatures cannot match a larger image. All other signatures still scan its bytes. `0` means no cap (the default).
- `--skip-unsized-hashes` (`skip_unsized_hashes` in `[limits]`) ignores file and PE section hash signatures whose file size is unknown (`*`). A few such signatures make every object need an MD5 and SHA-256 hash. Without them, the size filter alone decides whether an object is hashed, which skips that work on most files. Files that only those signatures detect are missed. At startup scour prints how many signatures the setting disables (13 in the official database at the time of writing).

- **Trigger-only LDB indexing:** compile-time AST analysis picks minimal rare required triggers (avoiding generic headers like `MZ`/`\x7fELF`), evaluating remaining subsignatures, PCREs, PE icons, and `VI:` lazily.
- **64-bit word-blocked 3-bit Bloom filters:** 4-byte anchor tables test 3 bits inside a single `u64` (~0.07% FPR) with 4× unrolled scanning and nocase anchors folded directly in.
- **Fixed-offset fast path (`SEC_FIXED`):** ~52,500 narrow fixed-offset triggers are probed only inside their own offset windows, with windows less than 64 bytes apart merged. With the official database that is about 6 KiB of every file and at most about 690 KiB of windows in a PE file. These triggers are not in the whole-file scan.
- **Streaming `.scdb` compiler:** writes large sections directly to disk and drops them immediately (~573 MB peak RAM).
- **Deterministic anchor cost model (`src/model.bin`):** `src/model.bin` is a plain 1.1 MB table of byte n-gram statistics of clean files for raw, executable and normalized-text data (unigram and bigram costs, the most frequent 3- and 4-grams, and the 4-grams found in the most files). The compiler uses it to pick the rarest anchor of each pattern and the logical-signature triggers expected to fire least on clean files. It contains no executable code or opaque ML weights and can be regenerated deterministically with `cargo run --release --bin gen_model` (inputs in `src/bin/gen_model.rs`).

## Fuzzing

`scour` ships both a stable-Rust multi-threaded mutation fuzzer (`fuzz_runner`), **22 focused `cargo-fuzz` / LLVM `libFuzzer` targets** (`fuzz/fuzz_targets/`: `fuzz_scanner`, `fuzz_http` [HTTP + ICAP/1.0], `fuzz_v090` [QR bytes/luma, strict CDR, ICAP, Prompt Shield, Micro-Emu, Byte-CNN, Native Host], `fuzz_sigs`, `fuzz_archives`, `fuzz_rar`, `fuzz_upx`, `fuzz_nsis`, `fuzz_pdf`, `fuzz_ole2`, `fuzz_mime`, `fuzz_docs`, `fuzz_img`, `fuzz_agent_db`, plus the combined `fuzz_parsers`) compiled with `overflow-checks = true`, and **ClusterFuzzLite** continuous PR + nightly fuzzing (`.clusterfuzzlite/` + `.github/workflows/cflite_*.yml`). Prior to `v0.1.0`, all core targets completed a **48-CPU-hour (~746M executions)** distributed ASan fuzzing campaign, extended in `v0.9.0` with targeted ASan + overflow fuzzing across QR, CDR, ICAP, Byte-CNN, and Native Messaging.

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
- **Audit status & vulnerability reporting:** `scour` (`v0.9`) has not yet undergone an independent third-party security audit. Always deploy it inside the provided sandboxed container tiers, and see [`SECURITY.md`](SECURITY.md) to report parser crashes, DoS bugs, or evasion bypasses privately.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
