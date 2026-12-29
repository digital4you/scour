# Scour Discoverability & Distribution Playbook

Everything inside the repos (README positioning, `docs/clamav-alternative.md`, SEO-ready GitHub Pages landing site in `site/`, GHCR & GitHub Release workflows, Flatpak AppStream metadata, and Homebrew/AUR templates) is ready. Below is the ordered checklist for external channels that actually drive Google, App Store, and LLM discovery for **"ClamAV alternative"** and **"ClamTk alternative"**.

---

## Phase 1 — GitHub Metadata, Pages & `v0.9.0` Release (Day 1, ~15 min)

1. **Tag & release `v0.9.0` on `digital4you/scour` first**, then `digital4you/scour-desktop` (so `release.yml` bundles `scour` `v0.9.0`, publishes `ghcr.io/digital4you/scour:latest`, and builds Linux + macOS `.dmg` + Windows artifacts).
2. **Enable GitHub Pages on `digital4you/scour`**:
   - Repo Settings → Pages → Source: **GitHub Actions** (triggers `.github/workflows/pages.yml` and publishes `https://digital4you.github.io/scour/`).
   - Submit `https://digital4you.github.io/scour/sitemap.xml` in Google Search Console & Bing Webmaster Tools so Google indexes it within days instead of weeks.
3. **Set GitHub About descriptions, homepage, and topics** (run with `gh` CLI):
   ```sh
   gh repo edit digital4you/scour \
     --description "Fast, low-memory, drop-in ClamAV (clamd) alternative in pure Rust (~6 MiB RAM vs ~1 GiB clamd) with HTTP REST, ICAP/1.0, CDR, QR quishing & Landlock" \
     --homepage "https://digital4you.github.io/scour/" \
     --add-topic clamav --add-topic clamav-alternative --add-topic clamd \
     --add-topic antivirus --add-topic malware-scanner --add-topic yara \
     --add-topic icap --add-topic landlock --add-topic self-hosted \
     --add-topic rust --add-topic cdr --add-topic security

   gh repo edit digital4you/scour-desktop \
     --description "Open-source Linux & macOS antivirus and ClamAV/ClamTk alternative — GPU-accelerated desktop console for scour (~6 MiB RAM, zero cloud telemetry)" \
     --homepage "https://digital4you.github.io/scour/" \
     --add-topic clamav-alternative --add-topic clamtk-alternative --add-topic linux-antivirus \
     --add-topic macos-antivirus --add-topic antivirus --add-topic edr \
     --add-topic rust --add-topic gpui --add-topic malware-scanner
   ```

---

## Phase 2 — High-Authority Directories & Package Stores (Week 1)

1. **AlternativeTo.net** (routinely #1–#3 on Google for *"ClamAV alternatives"* and *"ClamTk alternatives"*):
   - Submit **Scour** (`https://digital4you.github.io/scour/`): link as Open Source alternative to **ClamAV**, **VirusTotal** (self-hosted), and **Sophos**.
   - Submit **Scour Desktop** (`https://github.com/digital4you/scour-desktop`): link as Open Source Linux/macOS alternative to **ClamTk** and **ClamAV**.
2. **Curated Awesome Lists** (open concise, factual PRs following each repo's contribution guidelines):
   - `awesome-selfhosted/awesome-selfhosted` (Security / File Scanning) — one-liner:
     `- [Scour](https://digital4you.github.io/scour/) - Fast, low-memory, drop-in ClamAV (clamd) alternative in pure Rust (~6 MiB idle RAM) with HTTP REST, INSTREAM, ICAP/1.0, and CDR. ([Source Code](https://github.com/digital4you/scour)) Apache-2.0 Rust`
   - `awesome-foss/awesome-sysadmin`, `rust-unofficial/awesome-rust`, `sbilly/awesome-security`, `luong-komorebi/Awesome-Linux-Software`.
3. **Software Stores & Registries**:
   - **Flathub**: open submission PR on `flathub/flathub` using `scour-desktop/packaging/flatpak/ch.digital4you.Scour.yml` & updated `metainfo.xml` (puts Scour directly into GNOME Software & KDE Discover search for *"antivirus"* / *"clamav"*).
   - **Homebrew Tap**: create `digital4you/homebrew-tap` and drop in `packaging/homebrew/scour.rb` (Formula) + `scour-desktop.rb` (Cask) with real SHA-256s from `v0.9.0`.
   - **Arch AUR**: publish `scour-bin` and `scour-desktop-bin` from `packaging/aur/*/PKGBUILD` (generate `.SRCINFO` via `makepkg --printsrcinfo > .SRCINFO`).
   - **crates.io**: verify `cargo publish --dry-run` on `scour` (or `scour-av` if `scour` is taken on crates.io) for automatic `crates.io` + `lib.rs` indexing.

---

## Phase 3 — Community Launches & Deep-Dive Write-Up (Weeks 1–3)

Lead with reproducible benchmarks and architecture (not hype):

1. **Technical Deep-Dive Post** (publish on blog/Dev.to/Lobste.rs):
   - Working title: *"How we replaced ClamAV's 1 GiB RAM footprint with 6 MiB in pure Rust (with 100% differential parity)"*
   - Cover: mmap'd `.scdb` layout, word-blocked 64-bit Bloom filters, trigger-only AST indexing, Landlock sandboxing, and lessons from 746M+ ASan libFuzzer executions.
2. **Hacker News (`Show HN`)**:
   - Title: `Show HN: Scour – Drop-in ClamAV (clamd) alternative in pure Rust (~6 MiB RAM vs 1 GiB)`
   - Top comment: briefly explain the exact memory architecture, honest trade-offs (`INSTREAM`-only by design, no `.cbc` bytecode, audit status), and invite feedback.
3. **Targeted Subreddits & Ecosystem Forums** (space them out over 1–2 weeks):
   - `r/selfhosted` & `r/homelab`: focus on the 128 MiB Docker Compose swap for Nextcloud/Mailcow where `clamav/clamav` triggers OOM kills on 2–4 GB VPSes.
   - `r/linux`: focus on `scour-desktop` as a modern, real-time ClamTk alternative with Landlock Vault Shield & Dolphin/Nautilus integration.
   - `r/rust`: focus on pure-Rust unpacking (RAR5/UPX/DMG/HFS+/QR/CDR), zero-C-dep SIMD (`AVX2`/`NEON`), and 746M ASan fuzzing.
   - Nextcloud Community Forum & Rspamd Discussions: share the 10-line drop-in configuration from `docs/clamav-alternative.md`.
