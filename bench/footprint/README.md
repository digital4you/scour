# Grayscale images and email attachments

The baseline includes the preceding round of upload memory fixes. The candidate reuses decoded 8-bit grayscale pixels, scans MIME parts as they are decoded, and adds opt-in attachment findings. Both snapshots use the same release profile, Cargo.lock and Rust toolchain with default features disabled.

## Process measurements

Each row is the median of seven alternating before/after pairs on the same Linux VM. Each trial used a fresh daemon, a disabled result cache and the same fixture bytes and database. The database contained exact perceptual hashes for the image fixtures and a SHA-256 signature for a harmless attachment. Peak RSS comes from the daemon's lifetime VmHWM. CPU is server thread time for the complete batch. Concurrent clients started at a barrier and uploaded emails with different subjects.

| Workload | Peak RSS before → after (MiB) | CPU before → after (ms) |
| --- | ---: | ---: |
| 12 MP 8-bit grayscale JPEG | 51.75 → 19.56 | 418.7 → 133.2 |
| 12 MP color JPEG | 42.33 → 42.57 | 232.8 → 332.6 |
| Clean email with eight 1 MiB base64 attachments | 24.41 → 17.74 | 170.0 → 169.4 |
| Two simultaneous clean emails | 41.73 → 29.86 | 356.0 → 338.3 |
| Email with positives in positions 1 and 8, default scan | 24.59 → 17.70 | 140.0 → 35.5 |
| Same email with allmatch=1 | 24.48 → 17.91 | 193.5 → 185.5 |

The grayscale reduction was 32.20 MiB. The original code allocated an extra 34.33 MiB RGB buffer for the 12 million pixels. Process RSS also includes decoder allocations and the allocator's behavior. The RGB path showed no consistent memory benefit. Its CPU timings varied on the shared host. A second seven-pair color control pinned to one logical CPU measured 341.6 → 338.8 ms CPU and 42.59 → 42.58 MiB peak RSS.

On the candidate, seven paired scans of the positive email compared the default route with `attachment_details=1`. Median CPU was 43.9 → 181.1 ms and peak RSS was 17.64 → 17.70 MiB. Both attachments returned the same signature under their own part number and filename. All pre-existing response fields agreed between builds on the ordinary routes, excluding timing. The two hash implementations produced identical 64-bit values for all three benchmark images and 24 additional deterministic grayscale PNGs and JPEGs.

## Container measurements

Three alternating pairs per workload used the official ClamAV main 63 and daily 28194 database, a fresh 64 MiB cgroup v2 container per trial, two vCPUs, two scanner workers, zero swap, strict Landlock, a disk-backed spool and a disabled result cache. This measures cold scans on a host with cached database pages. Results are per-container memory charges and can differ from process RSS.

| Workload | Median memory.peak before → after (MiB) | Candidate range (MiB) |
| --- | ---: | ---: |
| 12 MP grayscale JPEG | 47.73 → 15.43 | 14.98–15.48 |
| One clean email | 26.41 → 26.46 | 26.41–26.53 |
| Two simultaneous clean emails | 50.27 → 40.53 | 40.50–50.36 |

The official-database runs show a repeatable image benefit. For email, the single-upload cgroup peak was flat and one concurrent candidate run reached the baseline range. All 18 containers returned clean verdicts and recorded zero OOM events. These runs cover the supplied workloads with an empty cache.

## Evidence and reproduction

Process samples, container counters, HTTP responses, hashes and build metadata are in [results.json](results.json), [cgroup.json](cgroup.json), [compatibility.json](compatibility.json) and [environment.json](environment.json). [source-diffs.tar.gz](source-diffs.tar.gz) reconstructs both tested source trees from commit `421936fa9afaa7150883017018dea43842330818`, including the edits present before this experiment.

Run from the repository root on Linux with Cargo, Python and ImageMagick. Set `study` to a fresh directory on a disk-backed filesystem. The build script reconstructs both sources from local Git history and builds the release daemons and image-hash probes.

```sh
study=$(mktemp -d /var/tmp/scour-footprint.XXXXXX)
bash bench/footprint/build.sh "$study"
python3 bench/footprint/measure.py bench "$study" "$study/results.json"
```

The optional container check uses the local scratch runtime image `scour:latest`. Compile the official database into `$study/official.scdb` with the baseline daemon and matching main.cvd and daily.cvd. The desktop contract check takes an existing endpoint-enabled scour executable as its second argument and uses temporary local listeners with auto-quarantine disabled.

```sh
"$study/before" compile -o "$study/official.scdb" /path/to/main.cvd /path/to/daily.cvd
python3 bench/footprint/container.py bench "$study" "$study/cgroup.json"
python3 bench/footprint/verify.py "$study" /path/to/endpoint-enabled/scour "$study/compatibility.json"
```
