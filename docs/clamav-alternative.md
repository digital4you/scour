# Replacing ClamAV (`clamd`) & ClamTk with Scour

`scour` is a pure-Rust, drop-in compatible **ClamAV® (`clamd`) alternative** designed for environments where `clamd`'s ~1 GiB resident memory footprint, 15-second startup time, and memory-doubling reloads are painful — such as small VPSes, Docker/Kubernetes upload services, Nextcloud, mail gateways, web proxies, and Linux/macOS desktops.

> *Disclaimer: `scour` is an independent open-source project compatible with ClamAV® signature databases and the stateless `INSTREAM` protocol. It is not affiliated with, endorsed by, or sponsored by Cisco Systems, Inc. or the ClamAV® project.*

---

## Side-by-Side Comparison: `scour` vs `ClamAV` vs `ClamTk`

| Capability | `ClamAV` (`clamd 1.5.4`) | `ClamTk` | `scour` + `scour-desktop` (`v0.9.0`) |
|---|---|---|---|
| **Idle Memory (full official DB)** | ~969 MiB RSS (956 MiB anon) | Uses `clamscan` (~1 GiB/run) | **~6 MiB RSS (<1 MiB anon) — 161× less** |
| **Cold Start / DB Load** | ~14.9 seconds | ~10–15 seconds per scan | **~10.5 ms (1,425× faster)** |
| **Live DB Reload** | Memory spikes ~2× (~1.9 GiB) | N/A | **Zero memory doubling, zero scan pause** |
| **Language & Memory Safety** | C / C++ (+ Rust subcomponents) | Perl GTK frontend | **100% pure Rust (zero C runtime deps)** |
| **Container Size** | ~300–500 MiB (+ DB) | N/A | **~13 MiB `FROM scratch` (zero shell)** |
| **Kernel Sandboxing** | Separate user/chroot | None | **In-process Linux Landlock / macOS Seatbelt** |
| **Protocols** | `clamd` socket/TCP | CLI wrapper | **HTTP/1.1 REST, `clamd` `INSTREAM`/`FILDES`, RFC 3507 `ICAP/1.0`** |
| **Signature Compatibility** | Official CVD + custom | ClamAV DB | **99.9998% official ClamAV parity + YARA + threat-intel hashes** |
| **Zero-Day / Beyond Signatures** | Heuristic flags | None | **Quad-Family ML (`Scour-ML` + embedded `MalConv-Nano` Byte-CNN), CDR Sanitizer, QR "Quishing" Decoder, Offline URL DB, AI Prompt-Injection Shield** |
| **Desktop Real-Time Protection** | `clamonacc` (CLI) | Manual scans only (archived upstream) | **GPU-accelerated `scour-desktop` GUI (Linux & macOS), real-time quarantine, EDR, Vault Shield, Attack Graph, Browser Companion** |

### What ClamAV Still Does Differently (Honest Trade-Offs)
- **Legacy filesystem commands (`SCAN` / `MULTISCAN` / `CONTSCAN`)**: `scour serve` intentionally only exposes **stateless streaming** (`INSTREAM` and `FILDES`), so the scanning daemon runs inside Landlock with zero host filesystem read access. Apps that pass raw server file paths to `clamd` should switch to `INSTREAM` mode (supported by Nextcloud, Rspamd, Amavis, Mailu, etc.) or use `scour scan` / `scour agent`.
- **Bytecode signatures (`.cbc`)**: `scour` does not execute ClamAV LLVM bytecode blobs; it covers 99.9998% of official ClamAV rules via native Rust parsers, logical triggers, PCREs, YARA, heuristics, and ML.
- **Third-party audit**: `scour` has undergone >746M ASan libFuzzer executions and 100% differential parity tests, but has not yet had an independent third-party audit. Always keep the default Landlock / container sandboxing enabled.

---

## 1. Docker Compose Drop-In for Nextcloud, Paperless-ngx & Self-Hosted Apps

In Nextcloud's **Antivirus for Files** app, configure **Mode: `ClamAV Daemon (Socket)`** or **`ClamAV Daemon` (TCP `INSTREAM`)** pointing to `scour:3310`.

Replace a ~1.2 GiB `clamav/clamav` container with a **128 MiB-capped** `scour` container:

```yaml
services:
  # 1. Periodic compiler: downloads official ClamAV + ESET + YARA-Forge feeds and writes /db/sigs.scdb
  scour-updater:
    image: ghcr.io/digital4you/scour:latest-full
    entrypoint: ["/bin/sh", "-c"]
    command:
      - |
        while true; do
          scour update --feeds clamav,eset,yara-forge \
            --feeds-dir /var/lib/scour/feeds \
            -o /db/sigs.scdb \
            --reload-url http://scour:8080/reload || true
          sleep 3600
        done
    volumes:
      - scour_db:/db
      - scour_feeds:/var/lib/scour/feeds
    restart: unless-stopped

  # 2. Air-gapped FROM scratch scanner (~6 MiB idle RSS, Landlock-sandboxed)
  scour:
    image: ghcr.io/digital4you/scour:latest
    command:
      - serve
      - --db=/db/sigs.scdb
      - --http=0.0.0.0:8080
      - --clamd-tcp=0.0.0.0:3310
      - --tmpdir=/var/spool/scour
      - --sandbox=auto
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    mem_limit: 128m
    memswap_limit: 128m
    volumes:
      - scour_db:/db:ro
      - scour_spill:/var/spool/scour
    restart: unless-stopped

volumes:
  scour_db:
  scour_feeds:
  scour_spill:
```

> **Nextcloud settings:** Admin → Security → Antivirus for Files → Mode: **Daemon**, Host: `scour`, Port: `3310`, Stream Length: `26214400` (25 MiB). Nextcloud automatically uses `INSTREAM`.

---

## 2. Mail Gateway Drop-In (Postfix + Rspamd / Amavis)

### Rspamd (`/etc/rspamd/local.d/antivirus.conf`)
Rspamd speaks `clamd` `INSTREAM` natively—point it straight at `scour`:

```ucl
scour {
  type = "clamav";
  action = "reject";
  message = '${SCANNER}: virus found: "${VIRUS}"';
  symbol = "CLAM_VIRUS";
  servers = "127.0.0.1:3310";
  # Or Unix socket: servers = "/run/scour/clamd.sock";
  scan_mime_parts = false; # let scour unpack MIME, TNEF, RAR5, PDF, and QR codes itself
  max_size = 52428800;
  log_clean = true;
}
```

Start `scour` with `--clamd-tcp 127.0.0.1:3310` (and optionally `--url-db /var/lib/scour/urls.scurl --url-policy alert` to catch phishing links and QR-code "quishing" images in email attachments!).

---

## 3. Web Proxy & Enterprise Gateway (Squid / HAProxy / Envoy via ICAP/1.0)

Start `scour serve` with its built-in pure-Rust **RFC 3507 ICAP/1.0** server and audit logging:

```sh
scour serve \
  --db /var/lib/scour/sigs.scdb \
  --url-db /var/lib/scour/urls.scurl --url-policy alert \
  --icap-tcp 127.0.0.1:1344 \
  --audit-log /var/log/scour/audit.jsonl \
  --syslog-addr 127.0.0.1:514
```

### Squid (`squid.conf`)
```text
icap_enable on
icap_send_client_ip on
icap_preview_enable on
icap_preview_size 1024

icap_service scour_resp respmod_precache bypass=0 icap://127.0.0.1:1344/respmod
icap_service scour_req  reqmod_precache  bypass=0 icap://127.0.0.1:1344/reqmod

adaptation_access scour_resp allow all
adaptation_access scour_req  allow all
```

Clean traffic hits `ICAP/1.0 204 No Modification Needed` (sub-millisecond on small payloads); malware receives `200 OK` with `X-Infection-Found` + an HTTP `403 Forbidden` block page and emits structured JSONL / Syslog CEF / Webhook alerts.

---

## 4. Desktop Alternative to ClamTk (Linux & macOS)

If you are looking for a maintained, real-time open-source desktop antivirus UI to replace **ClamTk** on Linux or run offline protection on **macOS**:

- Install **[`scour-desktop`](https://github.com/digital4you/scour-desktop)** (`.deb` / signed APT repo, `.flatpak`, `.AppImage`, or macOS `.dmg`).
- Runs completely locally with **zero cloud telemetry**: real-time folder monitoring, instant quarantine vault with forensic inspector & CDR Disarm-and-Restore, Vault Shield (Landlock / Seatbelt), Live Attack Graph, file-manager right-click actions, and a Zero-Cloud Firefox/Chrome companion extension.
