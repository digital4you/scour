//! Multi-threaded, zero-dependency seed-corpus mutation fuzzer runnable on stable Rust.
//!
//! Usage:
//!   cargo run --release --bin fuzz_runner -- [--secs 30] [--threads 4] [--crash-dir /tmp/crashes] [CORPUS_DIR...]
//!
//! Exercises all format parsers (`fuzz_all_parsers`), the full recursive scanner
//! (`fuzz_scanner`), signature/YARA parsers (`fuzz_sig_parsers`), and `.scdb` loader
//! under `catch_unwind`, recording any panic inputs or slow (>250ms) DoS inputs.

use scour::db::Db;
use scour::fuzzing;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn range(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() as usize) % n }
    }
}

const MAGICS: &[&[u8]] = &[
    b"PK\x03\x04",
    b"PK\x07\x08PK\x03\x04",
    b"7z\xBC\xAF\x27\x1C",
    b"Rar!\x1A\x07\x00",
    b"Rar!\x1A\x07\x01\x00",
    b"xar!\x00\x1C",
    b"UPX!\x0D\x09\x02\x08",
    b"\xEF\xBE\xAD\xDENullsoftInst",
    b"\x4C\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xC0\x00\x00\x00\x00\x00\x00\x46",
    b"\x1F\x8B\x08\x00",
    b"BZh91AY&SY",
    b"\xFD7zXZ\x00",
    b"\x28\xB5\x2F\xFD",
    b"MSCF\x00\x00\x00\x00",
    b"070701",
    b"070707",
    b"\xC7\x71",
    b"\x71\xC7",
    b"\x78\x9F\x3E\x22",
    b"SZDD\x88\xF0\x27\x33A\x00",
    b"(This file must be converted with BinHex 4.0)\n:",
    b"%PDF-1.7\n",
    b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1",
    b"{\\rtf1{\\object{\\*\\objdata ",
    b"\xE4\x52\x5C\x7B\x8C\xD8\xA7\x4D\xAE\xB1\x53\x78\xD0\x29\x96\xD3",
    b"MZ\x90\x00",
    b"\x7FELF\x02\x01\x01\x00",
    b"\x89PNG\r\n\x1A\n",
    b"\xFF\xD8\xFF\xE0",
    b"GIF89a",
    b"<svg onload=alert(1)><script>",
    b"From: a@b\r\nContent-Type: multipart/mixed; boundary=X\r\n\r\n--X\r\nContent-Transfer-Encoding: base64\r\n\r\n",
    b"SCDB\x07\x00\x00\x00",
];

const INTERESTING_U8: &[u8] = &[0x00, 0x01, 0x07, 0x08, 0x09, 0x0A, 0x0D, 0x1F, 0x20, 0x22, 0x28, 0x29, 0x3B, 0x5C, 0x7F, 0x80, 0x90, 0xFE, 0xFF];
const INTERESTING_U32: &[u32] = &[0, 1, 2, 16, 64, 255, 256, 4096, 65535, 65536, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFE, 0xFFFF_FFFF];

fn builtin_seeds() -> Vec<Vec<u8>> {
    let mut seeds: Vec<Vec<u8>> = MAGICS.iter().map(|m| m.to_vec()).collect();
    seeds.push(b"rule test { strings: $a = \"abc\" nocase $b = { 01 ?? [1-4] (AA|BB) } condition: any of them }".to_vec());
    seeds.push(b"deadbeef??[2-10](aa|bb)!(ccdd)cafebabe".to_vec());
    seeds.push(b"<a href=\"data:application/octet-stream;base64,TVqQAA==\">x</a>".to_vec());
    seeds.push(b"<?php eval(gzinflate(base64_decode('eJzLSM3JyQcABJgB8g=='))); ?>".to_vec());
    seeds.push(b"powershell -enc SQBFAFgA".to_vec());
    seeds.push(b"POST /scan?policy=strict&allmatch=1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer fuzz-secret-key\r\nContent-Type: multipart/form-data; boundary=BOUND\r\nContent-Length: 96\r\n\r\n--BOUND\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\nhi\r\n--BOUND--\r\n".to_vec());
    seeds.push(b"POST /scan HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n".to_vec());
    seeds
}

fn load_corpus(dirs: &[PathBuf]) -> Vec<Vec<u8>> {
    let mut seeds = builtin_seeds();
    let mut stack: Vec<PathBuf> = dirs.to_vec();
    while let Some(p) = stack.pop() {
        let Ok(md) = std::fs::symlink_metadata(&p) else { continue };
        if md.is_dir() {
            if let Ok(rd) = std::fs::read_dir(&p) {
                for e in rd.flatten() {
                    stack.push(e.path());
                }
            }
        } else if md.is_file() && md.len() <= (256 << 10) {
            if let Ok(b) = std::fs::read(&p) {
                if !b.is_empty() {
                    seeds.push(b);
                }
            }
        }
    }
    seeds
}

fn mutate(rng: &mut Rng, seeds: &[Vec<u8>], out: &mut Vec<u8>) {
    out.clear();
    let base = &seeds[rng.range(seeds.len())];
    out.extend_from_slice(base);
    let ops = 1 + rng.range(8);
    for _ in 0..ops {
        match rng.range(10) {
            0 if !out.is_empty() => {
                // Bit flip
                let idx = rng.range(out.len());
                out[idx] ^= 1 << (rng.next() & 7);
            }
            1 if !out.is_empty() => {
                // Interesting byte
                let idx = rng.range(out.len());
                out[idx] = INTERESTING_U8[rng.range(INTERESTING_U8.len())];
            }
            2 if out.len() >= 4 => {
                // Interesting u32 LE or BE
                let idx = rng.range(out.len() - 3);
                let val = INTERESTING_U32[rng.range(INTERESTING_U32.len())];
                let bytes = if rng.next() & 1 == 0 { val.to_le_bytes() } else { val.to_be_bytes() };
                out[idx..idx + 4].copy_from_slice(&bytes);
            }
            3 if out.len() > 2 => {
                // Truncate or delete slice
                let a = rng.range(out.len());
                let len = 1 + rng.range((out.len() - a).min(64));
                out.drain(a..a + len);
            }
            4 if out.len() < (64 << 10) => {
                // Insert random / repeated bytes
                let pos = rng.range(out.len() + 1);
                let len = 1 + rng.range(32);
                let byte = (rng.next() & 0xFF) as u8;
                out.splice(pos..pos, std::iter::repeat_n(byte, len));
            }
            5 => {
                // Prepend or inject format magic (triggers polyglot / container transitions)
                let m = MAGICS[rng.range(MAGICS.len())];
                if rng.next() & 1 == 0 {
                    out.splice(0..0, m.iter().copied());
                } else {
                    let pos = rng.range(out.len() + 1);
                    out.splice(pos..pos, m.iter().copied());
                }
            }
            6 if out.len() < (64 << 10) => {
                // Splice chunk from another seed
                let other = &seeds[rng.range(seeds.len())];
                if !other.is_empty() {
                    let s = rng.range(other.len());
                    let e = (s + 1 + rng.range(other.len() - s).min(512)).min(other.len());
                    let pos = rng.range(out.len() + 1);
                    out.splice(pos..pos, other[s..e].iter().copied());
                }
            }
            7 if !out.is_empty() => {
                // Arithmetic tweak
                let idx = rng.range(out.len());
                let delta = ((rng.next() % 33) as i16 - 16) as i8;
                out[idx] = out[idx].wrapping_add(delta as u8);
            }
            8 if out.len() >= 16 => {
                // Duplicate internal block (tests loops / compression / nesting)
                let s = rng.range(out.len() - 8);
                let l = 1 + rng.range((out.len() - s).min(64));
                let chunk = out[s..s + l].to_vec();
                let pos = rng.range(out.len() + 1);
                if out.len() + chunk.len() < (64 << 10) {
                    out.splice(pos..pos, chunk);
                }
            }
            _ => {
                // Fresh small random buffer
                if rng.range(16) == 0 {
                    let len = rng.range(256);
                    out.clear();
                    for _ in 0..len {
                        out.push((rng.next() & 0xFF) as u8);
                    }
                }
            }
        }
    }
    if out.len() > (128 << 10) {
        out.truncate(128 << 10);
    }
}

fn build_seed_db(dir: &Path) -> Arc<Db> {
    let ndb = dir.join("seed.ndb");
    let ldb = dir.join("seed.ldb");
    let cdb = dir.join("seed.cdb");
    let yar = dir.join("seed.yar");
    std::fs::write(&ndb, "Fuzz.Sig.Ndb:0:*:deadbeefcafebabe\nFuzz.Sig.Html:3:*:3c7363726970743e\n").unwrap();
    std::fs::write(
        &ldb,
        "Fuzz.Sig.Ldb;Engine:81-255,Target:0;0&1;deadbeef;cafebabe\n\
         Fuzz.Sig.Pcre;Engine:81-255,Target:0;0&1;3c737667;0/alert\\([0-9]+\\)/i\n",
    )
    .unwrap();
    std::fs::write(&cdb, "Fuzz.Sig.Cdb:CL_TYPE_ZIP:*:.*\\.exe$:*:*:*:*:*\n").unwrap();
    std::fs::write(
        &yar,
        "rule FuzzYara { strings: $a = \"evil_payload\" nocase condition: $a }\n",
    )
    .unwrap();
    let out = dir.join("seed.scdb");
    scour::compile::compile(&[ndb, ldb, cdb, yar], &out).expect("compile seed db");
    Arc::new(Db::open(&out).expect("open seed db"))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut secs: u64 = 20;
    let mut threads: usize = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
    let mut crash_dir = std::env::temp_dir().join(format!("scour-fuzz-crashes-{}", std::process::id()));
    let mut corpus_dirs: Vec<PathBuf> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--secs" if i + 1 < args.len() => { secs = args[i + 1].parse().unwrap_or(20); i += 2; }
            "--threads" if i + 1 < args.len() => { threads = args[i + 1].parse().unwrap_or(4).max(1); i += 2; }
            "--crash-dir" if i + 1 < args.len() => { crash_dir = PathBuf::from(&args[i + 1]); i += 2; }
            p => { corpus_dirs.push(PathBuf::from(p)); i += 1; }
        }
    }
    let _ = std::fs::create_dir_all(&crash_dir);
    let seeds = Arc::new(load_corpus(&corpus_dirs));
    let db = build_seed_db(&crash_dir);

    eprintln!(
        "scour fuzz_runner: {} seeds, {} threads, {}s duration (crash dir: {})",
        seeds.len(),
        threads,
        secs,
        crash_dir.display()
    );

    let iters = Arc::new(AtomicU64::new(0));
    let crashes = Arc::new(AtomicU64::new(0));
    let slow_count = Arc::new(AtomicU64::new(0));
    let slowest: Arc<Mutex<(Duration, usize)>> = Arc::new(Mutex::new((Duration::ZERO, 0)));
    let deadline = Instant::now() + Duration::from_secs(secs);

    std::thread::scope(|scope| {
        for tid in 0..threads {
            let seeds = seeds.clone();
            let db = db.clone();
            let iters = iters.clone();
            let crashes = crashes.clone();
            let slow_count = slow_count.clone();
            let slowest = slowest.clone();
            let crash_dir = crash_dir.clone();
            scope.spawn(move || {
                let mut rng = Rng(0x9E37_79B9_7F4A_7C15u64 ^ (tid as u64 + 1).wrapping_mul(0xBF58_476D_1CE4_E5B9));
                let mut buf = Vec::with_capacity(8192);
                let scdb_tmp = crash_dir.join(format!("fuzz-db-{tid}.scdb"));
                while Instant::now() < deadline {
                    mutate(&mut rng, &seeds, &mut buf);
                    let t0 = Instant::now();
                    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        fuzzing::fuzz_all_parsers(&buf);
                        fuzzing::fuzz_scanner(&db, &buf);
                        fuzzing::fuzz_sig_parsers(&buf);
                        fuzzing::fuzz_http(&buf);
                        if buf.starts_with(b"SCDB") {
                            let _ = std::fs::write(&scdb_tmp, &buf);
                            let _ = Db::open(&scdb_tmp);
                        }
                    }));
                    let dt = t0.elapsed();
                    let n = iters.fetch_add(1, Ordering::Relaxed) + 1;
                    if let Err(payload) = res {
                        let c = crashes.fetch_add(1, Ordering::Relaxed) + 1;
                        let msg = payload
                            .downcast_ref::<&str>()
                            .copied()
                            .or_else(|| payload.downcast_ref::<String>().map(|s| s.as_str()))
                            .unwrap_or("(non-string panic)");
                        let cp = crash_dir.join(format!("crash-{c}-t{tid}.bin"));
                        let _ = std::fs::write(&cp, &buf);
                        eprintln!("PANIC #{c} (len={}, iter={n}): {msg} -> saved {}", buf.len(), cp.display());
                    }
                    if dt > Duration::from_millis(250) {
                        let s = slow_count.fetch_add(1, Ordering::Relaxed) + 1;
                        let sp = crash_dir.join(format!("slow-{s}-{}ms-t{tid}.bin", dt.as_millis()));
                        let _ = std::fs::write(&sp, &buf);
                        eprintln!("SLOW #{s} ({:.1}ms, len={}): saved {}", dt.as_secs_f64() * 1000.0, buf.len(), sp.display());
                    }
                    let mut sl = slowest.lock().unwrap();
                    if dt > sl.0 {
                        *sl = (dt, buf.len());
                    }
                }
                let _ = std::fs::remove_file(&scdb_tmp);
            });
        }
    });

    let total = iters.load(Ordering::Relaxed);
    let total_crashes = crashes.load(Ordering::Relaxed);
    let total_slow = slow_count.load(Ordering::Relaxed);
    let (max_dt, max_len) = *slowest.lock().unwrap();
    eprintln!(
        "\n=== FUZZ SUMMARY ===\nIterations: {total} ({:.0} exec/s across {threads} threads)\nCrashes/panics: {total_crashes}\nSlow (>250ms): {total_slow} (slowest: {:.2}ms, len={max_len})\nMemory: {}",
        total as f64 / secs.max(1) as f64,
        max_dt.as_secs_f64() * 1000.0,
        scour::memstats()
    );
    if total_crashes > 0 {
        std::process::exit(1);
    }
}
