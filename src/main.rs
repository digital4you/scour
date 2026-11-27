mod compile;
mod cvd;
mod db;
mod engine;
mod filetype;
mod pattern;
mod server;

use anyhow::{bail, Context, Result};
use std::path::PathBuf;
use std::time::{Duration, Instant};

const USAGE: &str = "\
clamlite: small virus scanner using ClamAV signatures

USAGE:
  clamlite compile -o OUT.cldb DBDIR|FILE...
      Compile ClamAV databases (.cvd/.cld/.ndb/.ldb/.hdb/...) into one file.
      Run it after each freshclam update (freshclam's OnUpdateExecute).

  clamlite scan --db FILE.cldb [LIMITS] PATH...
      Scan files or directories once and print results.

  clamlite serve --db FILE.cldb [--socket PATH] [--tcp ADDR] [OPTIONS]
      Run a clamd-compatible daemon.
      --threads N            worker threads (default: CPU count)
      --stream-max-length N  INSTREAM size limit in bytes (default 100M)
      --tmpdir DIR           where large streams are spilled (default $TMPDIR or /var/tmp)
      --check-interval S     seconds between database file checks (default 60)
      --read-timeout S       socket read timeout (default 120)

LIMITS (scan and serve):
  --max-file-size N   --max-scan-size N   --max-recursion N   --max-files N
  Sizes accept K/M/G suffixes.
";

pub fn memstats() -> String {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let get = |k: &str| s.lines().find(|l| l.starts_with(k)).map(|l| l[k.len()..].trim().to_string()).unwrap_or_default();
    format!("VmRSS {} (anon {}, file-backed {}), VmHWM {}", get("VmRSS:"), get("RssAnon:"), get("RssFile:"), get("VmHWM:"))
}

fn parse_size(s: &str) -> Result<u64> {
    let (num, mul) = match s.chars().last() {
        Some('K' | 'k') => (&s[..s.len() - 1], 1u64 << 10),
        Some('M' | 'm') => (&s[..s.len() - 1], 1 << 20),
        Some('G' | 'g') => (&s[..s.len() - 1], 1 << 30),
        _ => (s, 1),
    };
    Ok(num.parse::<u64>().with_context(|| format!("bad size {s:?}"))? * mul)
}

struct Args(Vec<String>);
impl Args {
    fn take(&mut self, flag: &str) -> Option<String> {
        let i = self.0.iter().position(|a| a == flag)?;
        if i + 1 >= self.0.len() {
            return None;
        }
        let v = self.0.remove(i + 1);
        self.0.remove(i);
        Some(v)
    }
    fn limits(&mut self) -> Result<engine::Limits> {
        let mut l = engine::Limits::default();
        if let Some(v) = self.take("--max-file-size") {
            l.max_file_size = parse_size(&v)?;
        }
        if let Some(v) = self.take("--max-scan-size") {
            l.max_scan_size = parse_size(&v)?;
        }
        if let Some(v) = self.take("--max-recursion") {
            l.max_recursion = v.parse()?;
        }
        if let Some(v) = self.take("--max-files") {
            l.max_files = v.parse()?;
        }
        Ok(l)
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("clamlite: {e:#}");
        std::process::exit(2);
    }
}

fn run() -> Result<()> {
    let mut args = Args(std::env::args().skip(1).collect());
    if args.0.is_empty() {
        eprint!("{USAGE}");
        std::process::exit(2);
    }
    let cmd = args.0.remove(0);
    match cmd.as_str() {
        "compile" => {
            let out = args.take("-o").context("missing -o OUT")?;
            if args.0.is_empty() {
                bail!("no input databases given");
            }
            let t = Instant::now();
            let inputs: Vec<PathBuf> = args.0.iter().map(PathBuf::from).collect();
            compile::compile(&inputs, &PathBuf::from(out))?;
            eprintln!("Compile took {:.1}s; peak memory {}", t.elapsed().as_secs_f64(), memstats());
        }
        "scan" => {
            let dbp = args.take("--db").context("missing --db FILE")?;
            let limits = args.limits()?;
            let t = Instant::now();
            let db = db::Db::open(&PathBuf::from(dbp))?;
            let load = t.elapsed();
            let mut files = 0u64;
            let mut found = 0u64;
            let mut bytes = 0u64;
            let mut slowest = (Duration::ZERO, String::new());
            let mut stack: Vec<PathBuf> = args.0.iter().map(PathBuf::from).collect();
            stack.reverse();
            let t = Instant::now();
            while let Some(p) = stack.pop() {
                let md = match std::fs::symlink_metadata(&p) {
                    Ok(m) => m,
                    Err(e) => {
                        println!("{}: {e} ERROR", p.display());
                        continue;
                    }
                };
                if md.is_dir() {
                    if let Ok(rd) = std::fs::read_dir(&p) {
                        let mut v: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
                        v.sort_by(|a, b| b.cmp(a));
                        stack.extend(v);
                    }
                    continue;
                }
                if !md.is_file() {
                    continue;
                }
                let data = match std::fs::File::open(&p).and_then(|f| if md.len() == 0 { Ok(None) } else { unsafe { memmap2::Mmap::map(&f) }.map(Some) }) {
                    Ok(d) => d,
                    Err(e) => {
                        println!("{}: {e} ERROR", p.display());
                        continue;
                    }
                };
                let buf: &[u8] = data.as_deref().unwrap_or(&[]);
                let ft = Instant::now();
                let r = engine::Scanner::new(&db, &limits).scan(buf);
                let el = ft.elapsed();
                if el > slowest.0 {
                    slowest = (el, p.display().to_string());
                }
                files += 1;
                bytes += buf.len() as u64;
                match r {
                    Some(name) => {
                        found += 1;
                        println!("{}: {name} FOUND", p.display());
                    }
                    None => {
                        if std::env::var_os("CLAMLITE_QUIET").is_none() {
                            println!("{}: OK", p.display());
                        }
                    }
                }
            }
            let el = t.elapsed();
            eprintln!("\n----------- SCAN SUMMARY -----------");
            eprintln!("Database open: {:.1} ms", load.as_secs_f64() * 1000.0);
            eprintln!("Scanned files: {files} ({:.1} MiB)", bytes as f64 / 1048576.0);
            eprintln!("Infected files: {found}");
            eprintln!("Time: {:.3} s ({:.2} ms/file avg); slowest {:.1} ms: {}", el.as_secs_f64(), el.as_secs_f64() * 1000.0 / files.max(1) as f64, slowest.0.as_secs_f64() * 1000.0, slowest.1);
            eprintln!("Memory: {}", memstats());
            if found > 0 {
                std::process::exit(1);
            }
        }
        "serve" => {
            let db_path = PathBuf::from(args.take("--db").context("missing --db FILE")?);
            let unix_socket = args.take("--socket").map(PathBuf::from);
            let tcp = args.take("--tcp");
            let threads = match args.take("--threads") {
                Some(v) => v.parse()?,
                None => std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4),
            };
            let stream_max = args.take("--stream-max-length").map(|v| parse_size(&v)).transpose()?.unwrap_or(100 << 20);
            let tmpdir = args.take("--tmpdir").map(PathBuf::from).or_else(|| std::env::var_os("TMPDIR").map(PathBuf::from)).unwrap_or_else(|| PathBuf::from("/var/tmp"));
            let check_interval = Duration::from_secs(args.take("--check-interval").map(|v| v.parse()).transpose()?.unwrap_or(60));
            let read_timeout = Duration::from_secs(args.take("--read-timeout").map(|v| v.parse()).transpose()?.unwrap_or(120));
            let limits = args.limits()?;
            if !args.0.is_empty() {
                bail!("unexpected arguments: {:?}", args.0);
            }
            server::serve(server::Config { db_path, unix_socket, tcp, threads, limits, stream_max, tmpdir, check_interval, read_timeout })?;
        }
        "-h" | "--help" | "help" => print!("{USAGE}"),
        other => bail!("unknown command {other:?}\n\n{USAGE}"),
    }
    Ok(())
}
