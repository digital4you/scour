use anyhow::{bail, Context, Result};
use scour::{compile, config, db, engine, memstats, sandbox, server};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const USAGE: &str = "\
scour: fast, low-memory, Landlock-sandboxed file-upload security & malware scanner

USAGE:
  scour compile -o OUT.scdb [OPTIONS] DBDIR|FILE...
      Compile ClamAV databases (.cvd/.cld/.ndb/.ldb/.hdb/.cdb/.idb/.ign2/...), YARA
      rules (.yar/.yara), and hash feeds (.sha256/.md5/.sha1/.csv) into one .scdb file.
      --include-pua          include Potentially Unwanted Application (.pua) rules
      --skip-yara-indicators skip noisy informational *_INDICATOR_* YARA rules
      --ignore-sig PATTERN   ignore signature name or glob (* / ?), repeatable

  scour scan --db FILE.scdb [OPTIONS] [LIMITS] PATH...
      Scan local files or directories in parallel.
      --threads N            worker threads for multi-file scans (default: CPU count)
      --allmatch             report all matching signatures per file
      --quiet                only print infected files and errors

  scour serve [--config scour.toml] [--db FILE.scdb] [LISTENERS] [OPTIONS]
      Run the HTTP/1.1 scanning API (TCP and/or Unix socket) with optional
      stateless clamd INSTREAM compatibility.
      --config FILE          scour.toml configuration file
      --http ADDR            HTTP/1.1 API on TCP (e.g. 127.0.0.1:8080)
      --http-socket PATH     HTTP/1.1 API on Unix domain socket (air-gapped mode)
      --api-key KEY          require Authorization: Bearer KEY or X-API-Key
      --clamd-socket PATH    optional stateless clamd INSTREAM/FILDES Unix socket
      --clamd-tcp ADDR       optional stateless clamd INSTREAM TCP address
      --socket-mode OCTAL    Unix socket permissions (e.g. 0660)
      --sandbox MODE         Linux Landlock self-sandbox: auto (default), strict, or off
      --threads N            worker threads (default: CPU count)
      --cache-size N         BLAKE3 result cache entries (default 65536, 0 to disable)
      --stream-max-length N  max upload/stream size in bytes (default 100M)
      --tmpdir DIR           spill directory for uploads > 4 MiB (default OS temp dir)
      --spill-max N          aggregate bytes in active spill files (default largest input limit × workers)
      --image-work-memory N  concurrent image decode budget (default 64M; large images run alone)
      --check-interval S     seconds between database reload checks (default 60, 0 to disable)
      --read-timeout S       socket read/write timeout (default 120)

  scour update [OPTIONS]
      Download curated threat-intel feeds (ClamAV, MalwareBazaar, ESET, YARA-Forge,
      Sanesecurity, AmnestyTech) with ETag caching, compile into .scdb, and reload.
      --list-feeds           list available signature feeds & licenses
      --feeds LIST           comma-separated feeds (default: clamav,eset,yara-forge)
      --feeds-dir DIR        directory to cache downloaded feeds (default: ./feeds)
      -o FILE.scdb           compile downloaded feeds into this .scdb database
      --clamav-dir DIR       existing ClamAV database directory (e.g. /var/lib/clamav)
      --clamav-mirror URL    fetch main.cvd/daily.cvd from a private mirror URL
      --no-freshclam         do not invoke local freshclam
      --abusech-key KEY      auth.abuse.ch API key for malwarebazaar feed
      --extra PATH           additional local signature file/directory (repeatable)
      --ign2 FILE            .ign2 allow-list file (repeatable; supports * globs & YARA)
      --ignore-sig PATTERN   ignore signature name or glob (* / ?), repeatable
      --include-pua          include Potentially Unwanted Application (.pua) rules
      --include-indicators   include informational *_INDICATOR_* YARA rules (skipped by default)
      --reload-url URL       POST to running scour serve /reload after compiling
      --api-key KEY          API key for --reload-url

  scour agent [OPTIONS]
      Privilege-separated server/desktop endpoint daemon: watches directories,
      streams files to a sandboxed scour serve worker, manages quarantine, and
      serves a local Control API + SSE event stream for desktop UIs.
      --listen ADDR          local control API address (TCP host:port or unix:///path/to.sock; default: 127.0.0.1:8081)
      --api-key KEY          optional API key for control API
      --db FILE.scdb         auto-spawn a sandboxed local scour serve worker (bootstraps DB if missing)
      --scanner-url URL      connect to an existing scour serve (e.g. http://127.0.0.1:8080)
      --scanner-api-key KEY  API key for --scanner-url
      --watch DIR            directory to watch recursively (repeatable)
      --exclude SUBSTR       path substring to exclude (repeatable)
      --quarantine-dir DIR   quarantine vault directory (default: ./quarantine)
      --feeds-dir DIR        feeds cache dir for POST /agent/update (default: ./feeds)
      --feeds LIST           comma-separated feeds for updates
      --clamav-dir DIR       ClamAV directory for updates
      --no-quarantine        detect & report without auto-quarantining
      --policy-strict        enable strict policy alerts (macros, PDF JS, .lnk, polyglot)

LIMITS & POLICY ALERTS (scan and serve):
  --max-file-size N   --max-scan-size N   --max-recursion N   --max-files N
  --alert-encrypted   --alert-exceeds-max --alert-macros      --alert-pdf-js
  --alert-svg-script  --alert-polyglot    --alert-lnk
  Sizes accept K/M/G suffixes.
";

struct Args(Vec<String>);
impl Args {
    fn take(&mut self, flag: &str) -> Option<String> {
        let eq_prefix = format!("{flag}=");
        if let Some(i) = self.0.iter().position(|a| a.starts_with(&eq_prefix)) {
            let v = self.0.remove(i);
            return Some(v[eq_prefix.len()..].to_string());
        }
        let i = self.0.iter().position(|a| a == flag)?;
        if i + 1 >= self.0.len() {
            return None;
        }
        let v = self.0.remove(i + 1);
        self.0.remove(i);
        Some(v)
    }
    fn take_all(&mut self, flag: &str) -> Vec<String> {
        let mut out = Vec::new();
        while let Some(v) = self.take(flag) {
            out.push(v);
        }
        out
    }
    fn has(&mut self, flag: &str) -> bool {
        if let Some(i) = self.0.iter().position(|a| a == flag) {
            self.0.remove(i);
            true
        } else {
            false
        }
    }
    fn apply_limits(&mut self, l: &mut engine::Limits) -> Result<()> {
        if let Some(v) = self.take("--max-file-size") { l.max_file_size = config::parse_size(&v)?; }
        if let Some(v) = self.take("--max-scan-size") { l.max_scan_size = config::parse_size(&v)?; }
        if let Some(v) = self.take("--max-recursion") { l.max_recursion = v.parse()?; }
        if let Some(v) = self.take("--max-files") { l.max_files = v.parse()?; }
        if self.has("--alert-encrypted") { l.alert_encrypted = true; }
        if self.has("--alert-exceeds-max") { l.alert_exceeds_max = true; }
        if self.has("--alert-macros") { l.alert_macros = true; }
        if self.has("--alert-pdf-js") { l.alert_pdf_js = true; }
        if self.has("--alert-svg-script") { l.alert_svg_script = true; }
        if self.has("--alert-polyglot") { l.alert_polyglot = true; }
        if self.has("--alert-lnk") { l.alert_lnk = true; }
        Ok(())
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("scour: {e:#}");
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
            let include_pua = args.has("--include-pua");
            let skip_yara_indicators = args.has("--skip-yara-indicators");
            let ignore_sigs = args.take_all("--ignore-sig");
            if args.0.is_empty() {
                bail!("no input databases given");
            }
            let t = Instant::now();
            let inputs: Vec<PathBuf> = args.0.iter().map(PathBuf::from).collect();
            compile::compile_with_opts(
                &inputs,
                &PathBuf::from(out),
                compile::CompileOptions { include_pua, skip_yara_indicators, ignore_sigs },
            )?;
            eprintln!("Compile took {:.1}s; peak memory {}", t.elapsed().as_secs_f64(), memstats());
        }
        "scan" => {
            let dbp = args.take("--db").context("missing --db FILE")?;
            let threads = match args.take("--threads") {
                Some(v) => v.parse::<usize>()?.max(1),
                None => std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4),
            };
            let allmatch = args.has("--allmatch");
            let quiet = args.has("--quiet") || std::env::var_os("SCOUR_QUIET").is_some();
            let tmpdir = args
                .take("--tmpdir")
                .map(PathBuf::from)
                .or_else(|| std::env::var_os("TMPDIR").map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from("/var/tmp"));
            let mut limits = engine::Limits::default();
            args.apply_limits(&mut limits)?;

            let t = Instant::now();
            let db = db::Db::open(&PathBuf::from(dbp))?;
            let load = t.elapsed();

            // Walk paths to build file list
            let mut file_list: Vec<PathBuf> = Vec::new();
            let mut stack: Vec<PathBuf> = args.0.iter().map(PathBuf::from).collect();
            stack.reverse();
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
                if md.is_file() {
                    file_list.push(p);
                }
            }

            let t = Instant::now();
            let total_files = file_list.len() as u64;
            let workers = threads.min(file_list.len().max(1));
            let next_idx = AtomicU64::new(0);
            let total_bytes = AtomicU64::new(0);
            let total_found = AtomicU64::new(0);
            let slowest: Mutex<(Duration, String)> = Mutex::new((Duration::ZERO, String::new()));
            let outputs: Mutex<Vec<(usize, Vec<String>)>> = Mutex::new(Vec::with_capacity(file_list.len()));

            std::thread::scope(|scope| {
                for _ in 0..workers {
                    scope.spawn(|| loop {
                        let i = next_idx.fetch_add(1, Ordering::Relaxed) as usize;
                        if i >= file_list.len() {
                            break;
                        }
                        let p = &file_list[i];
                        let ft = Instant::now();
                        let mut lines = Vec::new();
                        match server::read_file_safe(p, limits.max_file_size, &tmpdir) {
                            Ok(server::Data::TooLarge) => {
                                if limits.alert_exceeds_max {
                                    total_found.fetch_add(1, Ordering::Relaxed);
                                    lines.push(format!("{}: Heuristics.Limits.Exceeded.MaxFileSize FOUND", p.display()));
                                } else if !quiet {
                                    lines.push(format!("{}: OK", p.display()));
                                }
                            }
                            Ok(data) => {
                                let slice = data.as_slice();
                                total_bytes.fetch_add(slice.len() as u64, Ordering::Relaxed);
                                let mut scanner = engine::Scanner::new(&db, &limits);
                                let hits = if allmatch {
                                    scanner.scan_all(slice)
                                } else {
                                    scanner.scan(slice).into_iter().collect()
                                };
                                if !hits.is_empty() {
                                    total_found.fetch_add(1, Ordering::Relaxed);
                                    for name in hits {
                                        lines.push(format!("{}: {name} FOUND", p.display()));
                                    }
                                } else if !quiet {
                                    lines.push(format!("{}: OK", p.display()));
                                }
                            }
                            Err(e) => lines.push(format!("{}: {e} ERROR", p.display())),
                        }
                        let el = ft.elapsed();
                        {
                            let mut sl = slowest.lock().unwrap();
                            if el > sl.0 {
                                *sl = (el, p.display().to_string());
                            }
                        }
                        if !lines.is_empty() {
                            outputs.lock().unwrap().push((i, lines));
                        }
                    });
                }
            });

            let mut out = outputs.into_inner().unwrap();
            out.sort_by_key(|(i, _)| *i);
            for (_, lines) in out {
                for l in lines {
                    println!("{l}");
                }
            }
            let el = t.elapsed();
            let bytes = total_bytes.load(Ordering::Relaxed);
            let found = total_found.load(Ordering::Relaxed);
            let sl = slowest.into_inner().unwrap();
            eprintln!("\n----------- SCAN SUMMARY -----------");
            eprintln!("Database open: {:.1} ms", load.as_secs_f64() * 1000.0);
            eprintln!("Scanned files: {total_files} ({:.1} MiB)", bytes as f64 / 1048576.0);
            eprintln!("Infected files: {found}");
            eprintln!(
                "Time: {:.3} s ({:.2} ms/file avg, {workers} thread{}); slowest {:.1} ms: {}",
                el.as_secs_f64(),
                el.as_secs_f64() * 1000.0 / total_files.max(1) as f64,
                if workers == 1 { "" } else { "s" },
                sl.0.as_secs_f64() * 1000.0,
                sl.1
            );
            eprintln!("Memory: {}", memstats());
            if found > 0 {
                std::process::exit(1);
            }
        }
        "serve" => {
            let fcfg = match args.take("--config") {
                Some(p) => config::load_config(&PathBuf::from(p))?,
                None => config::FileConfig::default(),
            };
            let db_path = args.take("--db").map(PathBuf::from).or(fcfg.db_path).context("missing --db FILE (or db in scour.toml)")?;
            let http = args.take("--http").or(fcfg.http_addr);
            let http_socket = args.take("--http-socket").map(PathBuf::from).or(fcfg.http_socket);
            let socket_mode = match args.take("--socket-mode") {
                Some(v) => Some(u32::from_str_radix(v.trim_start_matches("0o"), 8).context("bad --socket-mode")?),
                None => fcfg.socket_mode,
            };
            let http_api_key = args.take("--api-key").or(fcfg.http_api_key);
            let clamd_socket = args.take("--clamd-socket").map(PathBuf::from).or(fcfg.clamd_socket);
            let clamd_tcp = args.take("--clamd-tcp").or(fcfg.clamd_tcp);
            let sandbox_str = args.take("--sandbox").or(fcfg.sandbox).unwrap_or_else(|| "auto".into());
            let sandbox = sandbox::SandboxMode::parse(&sandbox_str)?;
            let threads = match args.take("--threads") {
                Some(v) => v.parse()?,
                None => fcfg.threads.unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4)),
            };
            let stream_max = args.take("--stream-max-length").map(|v| config::parse_size(&v)).transpose()?.or(fcfg.stream_max).unwrap_or(100 << 20);
            let image_work_memory = args.take("--image-work-memory").map(|v| config::parse_size(&v)).transpose()?
                .or(fcfg.image_work_memory).unwrap_or(64 << 20);
            let tmpdir = args
                .take("--tmpdir")
                .map(PathBuf::from)
                .or(fcfg.tmpdir)
                .or_else(|| std::env::var_os("TMPDIR").map(PathBuf::from))
                .unwrap_or_else(std::env::temp_dir);
            let check_interval = args
                .take("--check-interval")
                .map(|v| v.parse().map(Duration::from_secs))
                .transpose()?
                .or(fcfg.check_interval)
                .unwrap_or(Duration::from_secs(60));
            let read_timeout = args
                .take("--read-timeout")
                .map(|v| v.parse().map(Duration::from_secs))
                .transpose()?
                .or(fcfg.read_timeout)
                .unwrap_or(Duration::from_secs(120));
            let cache_size = args
                .take("--cache-size")
                .map(|v| v.parse())
                .transpose()?
                .or(fcfg.cache_size)
                .unwrap_or(65_536);
            let mut limits = fcfg.limits;
            args.apply_limits(&mut limits)?;
            let spill_max = args.take("--spill-max").map(|v| config::parse_size(&v)).transpose()?
                .or(fcfg.spill_max).unwrap_or_else(|| stream_max.max(limits.max_file_size).saturating_mul(threads.max(1) as u64));
            if !args.0.is_empty() {
                bail!("unexpected arguments: {:?}", args.0);
            }
            server::serve(server::Config {
                db_path,
                http,
                http_socket,
                socket_mode,
                http_api_key,
                clamd_socket,
                clamd_tcp,
                sandbox,
                threads,
                limits,
                stream_max,
                spill_max,
                image_work_memory,
                tmpdir,
                check_interval,
                read_timeout,
                cache_size,
            })?;
        }
        "update" => {
            #[cfg(not(feature = "endpoint"))]
            bail!("this scour binary was built without the 'endpoint' feature (container-minimal build)");
            #[cfg(feature = "endpoint")]
            {
                if args.has("--list-feeds") {
                    print!("{}", scour::update::list_feeds_text());
                    return Ok(());
                }
                let feeds: Vec<String> = match args.take("--feeds") {
                    Some(s) => s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect(),
                    None => scour::update::default_feed_ids(),
                };
                let feeds_dir = args.take("--feeds-dir").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("./feeds"));
                let out_db = args.take("-o").map(PathBuf::from);
                let clamav_dir = args.take("--clamav-dir").map(PathBuf::from);
                let clamav_mirror = args.take("--clamav-mirror");
                let run_freshclam = !args.has("--no-freshclam");
                let abusech_key = args.take("--abusech-key");
                let mut extra_inputs: Vec<PathBuf> = args.take_all("--extra").into_iter().map(PathBuf::from).collect();
                extra_inputs.extend(args.take_all("--ign2").into_iter().map(PathBuf::from));
                let ignore_sigs = args.take_all("--ignore-sig");
                let include_pua = args.has("--include-pua");
                let include_indicators = args.has("--include-indicators");
                let reload_url = args.take("--reload-url");
                let api_key = args.take("--api-key");
                if !args.0.is_empty() {
                    bail!("unexpected arguments: {:?}", args.0);
                }
                let rep = scour::update::run_update(&scour::update::UpdateOptions {
                    feeds,
                    feeds_dir,
                    out_db,
                    clamav_dir,
                    clamav_mirror,
                    run_freshclam,
                    extra_inputs,
                    include_pua,
                    include_indicators,
                    ignore_sigs,
                    abusech_key,
                    reload_url,
                    api_key,
                })?;
                eprintln!(
                    "scour update: finished {} feed(s) in {:.1}s (compiled={}, reloaded={})",
                    rep.feeds.len(),
                    rep.elapsed_ms as f64 / 1000.0,
                    rep.compiled_db.is_some(),
                    rep.reloaded
                );
            }
        }
        "agent" => {
            #[cfg(not(feature = "endpoint"))]
            bail!("this scour binary was built without the 'endpoint' feature (container-minimal build)");
            #[cfg(feature = "endpoint")]
            {
                let listen_addr = args.take("--listen").unwrap_or_else(|| "127.0.0.1:8081".into());
                let api_key = args.take("--api-key");
                let db_path = args.take("--db").map(PathBuf::from);
                let scanner_url = args.take("--scanner-url");
                let scanner_api_key = args.take("--scanner-api-key");
                let watch_paths: Vec<PathBuf> = args.take_all("--watch").into_iter().map(PathBuf::from).collect();
                let excludes = args.take_all("--exclude");
                let quarantine_dir = args.take("--quarantine-dir").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("./quarantine"));
                let feeds_dir = args.take("--feeds-dir").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("./feeds"));
                let feeds: Vec<String> = match args.take("--feeds") {
                    Some(s) => s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect(),
                    None => scour::update::default_feed_ids(),
                };
                let clamav_dir = args.take("--clamav-dir").map(PathBuf::from);
                let auto_quarantine = !args.has("--no-quarantine");
                let policy_strict = args.has("--policy-strict");
                if !args.0.is_empty() {
                    bail!("unexpected arguments: {:?}", args.0);
                }
                scour::agent::run_agent(scour::agent::AgentConfig {
                    listen_addr,
                    api_key,
                    scanner_url,
                    scanner_api_key,
                    db_path,
                    watch_paths,
                    excludes,
                    quarantine_dir,
                    feeds_dir,
                    feeds,
                    clamav_dir,
                    auto_quarantine,
                    policy_strict,
                })?;
            }
        }
        "-h" | "--help" | "help" => print!("{USAGE}"),
        other => bail!("unknown command {other:?}\n\n{USAGE}"),
    }
    Ok(())
}
