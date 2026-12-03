# Upload footprint benchmark

`upload.py` sends fixed-length HTTP requests over a Unix socket to a fresh release daemon for each trial. It compares every response field except `scan_ms` and `cached`. In paired runs it alternates which build goes first. Both binaries use the same compiled database, fixture bytes, worker count, and spill filesystem.

CPU is total server thread time from Linux `/proc/PID/task/*/schedstat` during the timed batch. Wall time includes upload and response. Peak RSS is process-lifetime `VmHWM`, including warm-up. A cold trial starts with an empty result cache. A warm trial first sends one strict-policy request, then times identical strict requests. Database and filesystem pages can already be in the OS cache. With multiple clients, CPU and wall time cover the whole batch.

## Reproduce

Build the baseline and candidate on the same machine with the same Rust toolchain and lockfile. The baseline for this comparison is commit `421936f`. Keep a separate copy of each executable. Generate the benign files once with Python 3.9+, ImageMagick and CMake with 7z support. The HTML fixture defaults to the packaged Node.js API manual and can be overridden with `--html`.

```sh
cargo build --release --locked --no-default-features --bin scour
python3 bench/fixtures.py /var/tmp/scour-fixtures
cd /var/tmp/scour-fixtures
/path/to/before compile -o official.scdb /path/to/main.cvd /path/to/daily.cvd
/path/to/before compile -o image.scdb image.ldb image.ndb
python3 /path/to/bench/upload.py --compare /path/to/after /path/to/before official.scdb camera.jpg manual.html members.7z upload.bin
python3 /path/to/bench/upload.py --compare /path/to/after /path/to/before image.scdb manual.html
python3 /path/to/bench/upload.py --clients 4 --compare /path/to/after /path/to/before image.scdb camera.jpg
```

The controlled image database isolates the cost of HTML normalization when no text rules apply, and image concurrency without the larger database working set. The 7z contains eight 2 MiB members. The large raw upload contains 48 MiB. Supply a disk-backed directory via `--spill-parent` to change the default `/var/tmp`.

## Measured results

Five paired trials per workload on a shared eight-vCPU Linux x86-64 VM used Rust 1.95.0, the release profile with default features disabled, and an ext4 spill directory. Each pair used identical fixture and database bytes. The official database was compiled from ClamAV main 63 and daily 28194, with SCDB SHA-256 `f6ce5befcb781460a3ceac21b00c08e74e0622220ce97307a4ae7999a0822ffd`. All compared verdicts, matches, hashes, types, entropy values and signals agreed.

| Workload | CPU ms before → after | Peak RSS MiB before → after | Wall ms before → after |
| --- | ---: | ---: | ---: |
| 12 MP JPEG, official DB, first scan | 324.92 → 267.92 | 88.47 → 42.63 | 596 → 627 |
| Same JPEG, repeat strict scan | 362.34 → 0.46 | 88.61 → 42.57 | 1,041 → 4 |
| 6.76 MiB HTML, official DB, first scan | 463.21 → 406.66 | 33.36 → 26.70 | 1,241 → 1,047 |
| Same HTML, image-only DB, first scan | 81.47 → 27.02 | 25.43 → 12.18 | 314 → 65 |
| Eight-member 7z, official DB, first scan | 437.16 → 377.21 | 41.14 → 20.41 | 1,000 → 868 |
| 48 MiB binary, official DB, first scan | 749.89 → 765.88 | 55.05 → 54.80 | 1,885 → 1,461 |
| Four simultaneous cold JPEGs, image-only DB | 1,247.38 → 1,242.12 | 317.46 → 46.37 | 1,632 → 3,345 |

The image budget admitted one large decode at a time in the four-client run. That cut peak RSS by 85% and roughly doubled batch latency. Large raw uploads still touch the whole mapped file. Their main benefit is that the disk-backed spill directory can accommodate a full request while the daemon enforces its aggregate storage budget. CPU and wall times varied with other work on the VM.

Separate Docker runs used the same host-built binaries in the scratch runtime, a warm official database, two vCPUs, four workers, strict Landlock, seccomp, and zero swap. In a 128 MiB container, the median cgroup v2 `memory.peak` for one JPEG fell from 83.88 to 38.14 MiB across three runs per build. With the updated binary and a 64 MiB limit, separate single uploads of the JPEG and 48 MiB binary peaked at 38.14 and 50.97 MiB. Both returned clean, with zero cgroup OOM events. Cgroup memory includes pages charged to the container and can differ from process RSS, particularly with shared file-backed pages.

Per-trial measurements, response data and cgroup counters are in [results.jsonl](results.jsonl).

The [grayscale and email follow-up](footprint/README.md) compares the scanner after these changes with the next implementation and measures opt-in attachment reporting.
