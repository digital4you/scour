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
      --delta-from OLD       write instead the delta database from the inputs OLD (repeatable,
                             DBDIR|FILE) to these for `serve --delta-cache`: what shapes the
                             scan, whole, and only the detection signatures OLD lacks. Exit
                             status 3, nothing written, where a delta would not be exact
                             (an ignore or allow entry removed, .ftm/.cfg/.idb changed, ...)

  scour url-compile -o OUT.scurl [OPTIONS] NAME:FORMAT:FILE...
      Compile local blocklist feeds into a URL database (separate from .scdb, replaced
      atomically). FORMAT: urls | domains | hosts | ips | urlhaus-csv | threatfox-csv |
      phishtank-csv. Host entries that are single labels, public suffixes or implausible
      are rejected; TLDs missing from the Public Suffix List are accepted and counted.
      --psl FILE               Public Suffix List to use instead of the embedded copy
      --popular FILE           popularity list in rank order (DOMAIN, RANK,DOMAIN or CSV with a
                               Domain column): host and root-page entries for its first
                               --popular-top domains (or www. plus one) are dropped and listed
                               in OUT.scurl.popular-dropped.tsv (without it: a warning)
      --popular-top N          rows of --popular used (default 10000)
      --allow FILE             allow-list hosts, one per line (repeatable); host and IP
                               entries never apply to them or their subdomains
      --no-default-allow       drop the built-in allow-list (see --list-defaults)
      --redirectors FILE       opaque redirectors, HOST or HOST/PATH per line (repeatable)
      --no-default-redirectors drop the built-in shortener/click-tracker list
      --list-defaults          print the built-in allow-list, redirectors and wrapper decoders

  scour url --db FILE.scurl [--json] [--explain] [URL...]
      Look up URLs (arguments, or one per line on stdin) in a local URL database; no
      network access. Destinations embedded in link wrappers are unwrapped and looked up
      too. Each URL is listed (feed, kind, matching expression) or not listed; not
      listed does not mean safe. Every URL also gets offline heuristic signals and a
      score; from the threshold on it is reported as suspicious, with the reasons.
      Exit status 1 if any URL is listed (suspicious URLs do not change it).
      --json                 one JSON object per URL with the unwrapping chain, signals, score
      --explain              show canonical forms, lookup expressions, registrable domain and
                             every signal with its weight for each level

  scour hash [--json] [--max-file-size N] FILE...
      Print SHA-256, MD5 and the similarity hashes of each file: PE import hash as ClamAV
      computes it (MD5:LENGTH, - when there is none), TLSH (T1..., - below 50 bytes or too
      uniform) and ssdeep. --json prints one JSON object per file.
  scour hash --compare A B
      Distance of two TLSH digests (or files) and score of two ssdeep digests (or files);
      with - instead of A B, pairs are read from stdin, one A<TAB>B per line.

  scour sim-compile -o OUT.scsim [OPTIONS] NAME:FORMAT:FILE...
      Compile lists of known-bad similarity values into a similarity database (separate from
      .scdb, replaced atomically). FORMAT: imphash | clamav-imp | tlsh | ssdeep |
      malwarebazaar-csv (one sample per row with imphash, ssdeep and tlsh columns).
      --exclude FILE           values never to list (import hashes, TLSH or ssdeep digests)
      --no-default-exclude     drop the built-in generic import hashes (see --list-defaults)
      --list-defaults          print the built-in exclusions

  scour ml-compile -o OUT.scml [--meta TEXT] --model KIND=FILE.model[:REPORT[:ALERT]]...
      Compile one or more LightGBM binary-classification text models into a compact,
      BLAKE3-verified .scml specialist bundle. KIND: win32 | win64 | dotnet | elf | pdf | apk | pe | all.

  scour ml-score [--ml-db FILE.scml] [--json] [--dump-features] FILE...
      Score files directly with a compiled .scml static ML bundle (with Saabas feature-group
      explainability), or omit --ml-db to score scripts + PE/ELF binaries with built-in specialists.
      Exit status 1 if any file exceeds the specialist's alert threshold.

  scour byte-cnn [--model FILE.scnn] [--json] FILE...
      Score PE/ELF binaries directly with the pure-Rust Int8 MalConv-Nano Multi-Scale Gated
      Byte-CNN (71.3 KiB embedded default, zero crates) with Header/Entry/Tail region attribution.

  scour edr [--scan-procs [--all-users] | --memscan PID --db FILE.scdb | --freeze|--resume|--kill PID | --gate --db FILE.scdb [--enforce] [MOUNT...]] [--ml-db FILE.scml] [--json]
      Layer 2 Behavioral EDR: audit live /proc process lineages, scan process RAM for unpacked
      payloads, safely freeze/resume/kill suspicious PIDs, or run the privileged Linux fanotify
      pre-execution gate (FAN_OPEN_EXEC_PERM).

  scour detonate [--db FILE.scdb] [--ml-db FILE.scml] [--timeout-ms N] [--json] FILE
      Layer 5 Micro-Sandbox: detonate a suspicious binary or script inside an ephemeral,
      networkless bubblewrap + strace glass box with decoy honey-files and re-scan drops.

  scour posture [--offline] [--json] [--dropin SERVICE [--allow-network]]
      Layer 6 Proactive Posture: audit installed packages against OSV.dev CVEs, listening ports,
      system hygiene, and Landlock virtual-patch recommendations (or generate systemd drop-ins).

  scour confine --profile reader|media|browser|builder|strict -- CMD [ARGS...]
      Layer 6 Virtual Patching: execute any command inside a real Linux kernel Landlock sandbox
      that restricts filesystem reads/writes even if the program has an unpatched 0-day RCE.

  scour shield [--profile vault|viewer|browser|dev|strict] [--no-net] [--deny PATH] -- CMD...
  scour shield list [--json] | enable APP | disable APP
      Proactive Landlock Vault Shield: runs any desktop app normally while physically blocking
      kernel access to Credential Vault (~/.ssh, ~/.aws, ~/.gnupg, keyrings) & Persistence paths
      (~/.config/autostart, ~/.config/systemd, ~/.local/bin). Also manages user .desktop wrappers.

  scour sanitize [-o OUT] [--strict] [--no-strip-prompts] [--json] FILE
      Pure-Rust Content Disarm & Reconstruction (CDR) + AI Prompt-Injection Shield: rebuilds
      images (PNG/JPEG/GIF/BMP/TIFF/WebP), disarms PDFs (JS/OpenAction/Launch/XFA/polyglots),
      reconstructs OOXML (DOCX/XLSX/PPTX macros/external rels/DDE), cleans SVG/HTML, and strips
      invisible Unicode steganography & hidden prompt injections.

  scour emu [--max-insns N] [--json] FILE
      Zero-OS-Execution Pure-Rust x86_64 Micro-Emulator: safely emulates suspect decrypt stubs
      in a bounded 256 KiB memory array (<= 50k instructions) to unpack hidden C2 URLs & payloads.

  scour netgraph [--json]
      Live Kernel Network Telemetry & Attack Graph: correlates active outbound sockets with PID
      lineage, detects suspicious C2 / LOLBin / memfd network activity, and probes eBPF BTF readiness.

  scour ai-model list|download ID|remove ID [--json]
      Optional local on-device analyst GGUF presets (e.g. lfm2.5-1.2b, qwen2.5-coder-1.5b) for
      offline plain-English/German incident briefings (never bundled; strictly opt-in).

  scour vaccine [--out-dir DIR] [--reason TEXT] [--no-verify] [--json] FILE
      Layer 7A Self-Immunization: synthesize a verified Zero-FP Auto-YARA + TLSH vaccine rule
      from a confirmed zero-day sample (tested against local clean binaries before saving).

  scour soc [--llm-url URL] [--llm-model MODEL] [--json] FILE
      Layer 7B AI SOC Analyst: generate an offline MITRE ATT&CK Threat Dossier for any artifact,
      optionally enriched by a local Ollama or OpenAI-compatible LLM (SCOUR_AI_URL).

  scour scan --db FILE.scdb [OPTIONS] [LIMITS] PATH...
      Scan local files or directories in parallel.
      Exit status: 0 nothing found, 1 at least one detection, 2 nothing found but a path could
      not be read or scanned (`PATH: reason ERROR`, counted as `Total errors` in the summary).
      --threads N            worker threads for multi-file scans (default: CPU count)
      --allmatch             report all matching signatures per file
      --quiet                only print infected files, listed URLs and errors
      --url-db FILE.scurl    check URLs found in the scanned files against a URL database;
                             each listed URL is printed as PATH: Url.Listed.FEED.KIND LISTED URL
      --url-policy POLICY    report (default: listed, verdict unchanged), alert (listed URLs
                             count as detections, exit status 1) or off (no URL checks)
      --url-heuristics MODE  suspicious URLs (heuristic score >= threshold, listed or not):
                             report (default: PATH: Url.Suspicious.SIGNAL SUSPICIOUS URL
                             lines, verdict unchanged), alert (count as detections) or off
      --sim-db FILE.scsim    compare each file and each PE object inside it with a similarity
                             database; matches are printed as PATH: Sim.KIND.LABEL SIMILAR VALUE
      --sim-policy POLICY    report (default: verdict unchanged), alert (matches count as
                             detections, exit status 1) or off
      --sim-budget X         expected false matches per object and hash kind (default 0.001):
                             TLSH maximum (up to 40) and ssdeep minimum (down to 70) are
                             chosen from the number of listed digests
      --sim-tlsh-max N       TLSH match: distance at most N (instead of the budget)
      --sim-ssdeep-min N     ssdeep match: score at least N (instead of the budget)
      --ml-db FILE.scml      static ML zero-day model bundle (reloaded on change / POST /ml/reload)
      --ml-policy POLICY     report (default: in /scan JSON; alert_ml=1, ml=alert or policy=strict
                             per request raises it), alert (also over clamd) or off
      --file-heuristics MODE scored behaviour heuristics (auto-run macros starting processes,
                             shortcuts with encoded commands, double extensions, ...): report
                             (default: PATH: Suspicious.FAMILY.SIGNAL SUSPICIOUS (score ...)
                             lines on standard error at score >= 10, verdict unchanged), alert (count as
                             detections, exit status 1) or off (nothing computed)
      --explain-heuristics   print every heuristic signal of each file with weight, meaning,
                             detail and object path
      --ml-db FILE.scml      evaluate supported files (PE, ELF, PDF, APK) with a compiled static
                             ML zero-day bundle
      --ml-policy POLICY     report (default: log suspicious ML scores to stderr, verdict unchanged),
                             alert (ML.ZeroDay.* detections count as FOUND, exit status 1), or off
      --hashes               also print PATH: HASHES sha256 .. md5 .. imphash .. tlsh .. ssdeep ..
      --skip-unsized-hashes  ignore hash signatures without a file size (fewer detections, less CPU)
      --image-max-pixels N   skip fuzzy image hashing above N pixels (default 0 = no cap)

  scour serve [--config scour.toml] [--db FILE.scdb] [LISTENERS] [OPTIONS]
      Run the HTTP/1.1 scanning API (TCP and/or Unix socket) with optional
      stateless clamd INSTREAM compatibility.
      --config FILE          scour.toml configuration file
      --http ADDR            HTTP/1.1 API on TCP (e.g. 127.0.0.1:8080)
      --http-socket PATH     HTTP/1.1 API on Unix domain socket (air-gapped mode)
      --api-key KEY          require Authorization: Bearer KEY or X-API-Key
      --url-db FILE.scurl    URL database for POST /url and URL checks of scanned files
                             (reloaded on change, independently)
      --url-policy POLICY    URLs in scanned files: report (default: listed in /scan JSON,
                             verdict unchanged; alert_url=1 or policy=strict per request
                             raises it), alert (count as detections, also over clamd) or off
      --url-heuristics MODE  suspicious URLs in scanned files: report (default: in /scan
                             JSON, never a detection), alert (count as detections, also over
                             clamd) or off; not raised per request
      --file-heuristics MODE scored behaviour heuristics of scanned files: report (default:
                             in /scan JSON, verdict unchanged; alert_heur=1 or policy=strict
                             per request raises it), alert (also over clamd) or off
      --sim-db FILE.scsim    similarity database for scanned files (reloaded on change)
      --sim-policy POLICY    report (default: in /scan JSON, verdict unchanged; alert_sim=1 or
                             policy=strict per request raises it), alert (also over clamd) or off
      --sim-budget X         expected false matches per object and hash kind (default 0.001)
      --sim-tlsh-max N       TLSH match: distance at most N (instead of the budget)
      --sim-ssdeep-min N     ssdeep match: score at least N (instead of the budget)
      --ml-db FILE.scml      static ML zero-day model bundle (reloaded on change / POST /ml/reload)
      --ml-policy POLICY     report (default: in /scan JSON; alert_ml=1, ml=alert or policy=strict
                             per request raises it), alert (also over clamd) or off
      --clamd-socket PATH    optional stateless clamd INSTREAM/FILDES Unix socket
      --clamd-tcp ADDR       optional stateless clamd INSTREAM TCP address
      --socket-mode OCTAL    Unix socket permissions (e.g. 0660)
      --sandbox MODE         Linux Landlock self-sandbox: auto (default), strict, or off
      --threads N            worker threads (default: CPU count)
      --cache-size N         BLAKE3 result cache entries (default 65536, 0 to disable)
      --delta-cache          on a reload that comes with a valid delta database (DB.delta,
                             written by `scour update --delta`), keep the clean all-match
                             results and answer them by a scan with the delta alone
      --stream-max-length N  max upload/stream size in bytes (default 100M)
      --tmpdir DIR           spill directory for uploads > 4 MiB (default OS temp dir)
      --spill-max N          aggregate bytes in active spill files (default largest input limit × workers)
      --image-work-memory N  concurrent image decode budget (default 64M; large images run alone)
      --image-max-pixels N   skip fuzzy image hashing above N pixels (default 0 = no cap)
      --skip-unsized-hashes  ignore hash signatures without a file size (fewer detections, less CPU)
      --check-interval S     seconds between database reload checks (default 60, 0 to disable)
      --read-timeout S       socket read/write timeout (default 120)

  scour update [OPTIONS]
      Download curated threat-intel feeds (ClamAV, MalwareBazaar, ESET, YARA-Forge,
      Sanesecurity, AmnestyTech) with ETag caching, compile into .scdb, and reload.
      With --url-db, also download URL blocklist feeds (each at most as often as its
      provider allows) and compile them into a URL database.
      --list-feeds           list available signature and URL feeds & licenses
      --feeds LIST           comma-separated feeds (default: clamav,eset,yara-forge,scour-ml)
      --feeds-dir DIR        directory to cache downloaded feeds (default: ./feeds)
      -o FILE.scdb           compile downloaded feeds into this .scdb database
      --clamav-dir DIR       existing ClamAV database directory (e.g. /var/lib/clamav)
      --clamav-mirror URL    fetch main.cvd/daily.cvd from a private mirror URL
      --no-freshclam         do not invoke local freshclam
      --abusech-key KEY      auth.abuse.ch Auth-Key (malwarebazaar, urlhaus, threatfox)
      --extra PATH           additional local signature file/directory (repeatable)
      --ign2 FILE            .ign2 allow-list file (repeatable; supports * globs & YARA)
      --ignore-sig PATTERN   ignore signature name or glob (* / ?), repeatable
      --include-pua          include Potentially Unwanted Application (.pua) rules
      --include-indicators   include informational *_INDICATOR_* YARA rules (skipped by default)
      --delta                also write the delta database FILE.scdb.delta from the previous
                             inputs (indexed in FILE.scdb.inputs) to these, for `serve
                             --delta-cache`; none where it would not be exact
      --reload-url URL       POST to running scour serve /reload after compiling
      --api-key KEY          API key for --reload-url and --url-reload-url
      --url-db FILE.scurl    also update the URL feeds and compile them into this file
      --url-only             update only the URL feeds and --url-db (no signature feeds)
      --url-feeds LIST       comma-separated URL feeds (default: cert-pl,feodo)
      --url-popular-top N    drop host and root-page entries for the first N domains of the
                             Majestic Million, listed in FILE.scurl.popular-dropped.tsv
                             (default 10000, 0 = no popular-domain guard)
      --url-stale-days N     warn when a feed's entries have not changed for N days
                             (default 14, 0 = never)
      --url-allow FILE       allow-list hosts for the URL database (repeatable)
      --url-mirror LIST=URL  download one URL list (or public-suffix-list, popular-domains)
                             from URL instead
      --url-reload-url URL   POST to running scour serve /url/reload after compiling
      --phishtank-key KEY    PhishTank application key (phishtank feed; or PHISHTANK_APP_KEY)
      --phishtank-user NAME  PhishTank user name, sent as User-Agent phishtank/NAME
                             (or PHISHTANK_USER)
      --sim-db FILE.scsim    also update and compile a similarity database (.scsim)
      --sim-only             update only the similarity database (no signature/URL feeds)
      --sim-input SPEC       local NAME:FORMAT:FILE list for --sim-db (repeatable; skips
                             MalwareBazaar full.csv.zip download, no API key required)
      --sim-exclude FILE     values never to list in --sim-db (repeatable)
      --sim-no-default-exclude  drop built-in generic import-hash exclusions for --sim-db
      --sim-force            ignore the 6h fetch interval and force recompile of --sim-db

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
      --no-notifications     disable desktop quarantine notifications
      --policy-strict        enable strict policy alerts (macros, PDF JS, .lnk, polyglot)

LIMITS & POLICY ALERTS (scan and serve):
  --max-file-size N   --max-scan-size N   --max-recursion N   --max-files N   --max-scan-time MS
  --alert-encrypted   --alert-exceeds-max --alert-macros      --alert-pdf-js
  --alert-svg-script  --alert-polyglot    --alert-lnk
  --phishing MODE     phishing links in mail (.pdb/.wdb, Heuristics.Phishing.Email.*):
                      alert (default, as ClamAV), report (listed, verdict unchanged), off
  --alert-phishing-ssl    also report shown https:// links whose target is not https
  --alert-phishing-cloak  also report links with a %00 in the target host
  Sizes accept K/M/G suffixes.
";

/// Numeric option value from 0 to `max`, or `default` when absent.
fn num_value(flag: &str, v: Option<String>, default: u64, max: u64) -> Result<u64> {
    match v {
        None => Ok(default),
        Some(v) => v.trim().parse::<u64>().ok().filter(|n| *n <= max).with_context(|| format!("{flag} {v:?}: expected a number from 0 to {max}")),
    }
}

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
        if let Some(v) = self.take("--max-scan-time") { l.max_scan_ms = v.parse().context("bad --max-scan-time")?; }
        if self.has("--alert-encrypted") { l.alert_encrypted = true; }
        if self.has("--alert-exceeds-max") { l.alert_exceeds_max = true; }
        if self.has("--alert-macros") { l.alert_macros = true; }
        if self.has("--alert-pdf-js") { l.alert_pdf_js = true; }
        if self.has("--alert-svg-script") { l.alert_svg_script = true; }
        if self.has("--alert-polyglot") { l.alert_polyglot = true; }
        if self.has("--alert-lnk") { l.alert_lnk = true; }
        if self.has("--alert-prompt-injection") { l.alert_prompt_injection = true; }
        if let Some(v) = self.take("--phishing") { l.phishing = scour::url::extract::Policy::parse(&v).context("--phishing")?; }
        if self.has("--alert-phishing-ssl") { l.phishing_opts.ssl = true; }
        if self.has("--alert-phishing-cloak") { l.phishing_opts.cloak = true; }
        if self.has("--skip-unsized-hashes") { l.skip_unsized_hashes = true; }
        if let Some(v) = self.take("--image-max-pixels") { l.max_image_pixels = v.parse().context("bad --image-max-pixels")?; }
        Ok(())
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("scour: {e:#}");
        std::process::exit(2);
    }
}

#[optimize(size)]
fn run() -> Result<()> {
    let mut args = Args(std::env::args().skip(1).collect());
    if args.0.is_empty() {
        eprint!("{USAGE}");
        std::process::exit(2);
    }
    let cmd = args.0.remove(0);
    match cmd.as_str() {
        "--version" | "-V" | "version" => {
            println!("scour {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        "compile" => {
            let out = args.take("-o").context("missing -o OUT")?;
            let include_pua = args.has("--include-pua");
            let skip_yara_indicators = args.has("--skip-yara-indicators");
            let ignore_sigs = args.take_all("--ignore-sig");
            let delta_from: Vec<PathBuf> = args.take_all("--delta-from").iter().map(PathBuf::from).collect();
            if args.0.is_empty() {
                bail!("no input databases given");
            }
            let t = Instant::now();
            let inputs: Vec<PathBuf> = args.0.iter().map(PathBuf::from).collect();
            let opts = compile::CompileOptions { include_pua, skip_yara_indicators, ignore_sigs };
            if delta_from.is_empty() {
                compile::compile_with_opts(&inputs, &PathBuf::from(out), opts)?;
            } else if let Some(why) = compile::compile_delta(&delta_from, &inputs, &PathBuf::from(out), opts)? {
                eprintln!("scour compile: no delta database: {why}");
                std::process::exit(3);
            }
            eprintln!("Compile took {:.1}s; peak memory {}", t.elapsed().as_secs_f64(), memstats());
        }
        "url-compile" => {
            if args.has("--list-defaults") {
                print!("{}", scour::url::build::defaults_text());
                return Ok(());
            }
            let out = args.take("-o").context("missing -o OUT")?;
            let allow_files = args.take_all("--allow").into_iter().map(PathBuf::from).collect();
            let redirector_files = args.take_all("--redirectors").into_iter().map(PathBuf::from).collect();
            let default_allow = !args.has("--no-default-allow");
            let default_redirectors = !args.has("--no-default-redirectors");
            let psl_file = args.take("--psl").map(PathBuf::from);
            let popular_file = args.take("--popular").map(PathBuf::from);
            let popular_top = num_value(
                "--popular-top",
                args.take("--popular-top"),
                scour::url::build::POPULAR_DEFAULT_TOP as u64,
                scour::url::build::POPULAR_MAX_TOP as u64,
            )? as usize;
            if let Some(flag) = args.0.iter().find(|a| a.starts_with("--")) {
                bail!("unknown option {flag}");
            }
            let feeds = args.0.iter().map(|a| scour::url::build::FeedSpec::parse(a)).collect::<Result<Vec<_>>>()?;
            let t = Instant::now();
            let opts = scour::url::build::CompileOptions {
                feeds,
                allow_files,
                default_allow,
                redirector_files,
                default_redirectors,
                psl_file,
                popular_file,
                popular_top,
                stale_days: 0,
            };
            let compiled = scour::url::build::compile(&opts, &PathBuf::from(&out))?;
            eprint!("{}", scour::url::build::summary(&compiled, &out));
            eprintln!("URL compile took {:.1}s; peak memory {}", t.elapsed().as_secs_f64(), memstats());
        }
        "hash" => {
            if args.has("--compare") {
                if args.0.iter().any(|a| a.starts_with("--")) || !(args.0.len() == 2 || args.0 == ["-"]) {
                    bail!("usage: scour hash --compare A B | -");
                }
                return scour::sim::run_compare_cli(&args.0);
            }
            let json = args.has("--json");
            let max = match args.take("--max-file-size") {
                Some(v) => config::parse_size(&v)?,
                None => engine::Limits::default().max_file_size,
            };
            if let Some(flag) = args.0.iter().find(|a| a.starts_with("--")) {
                bail!("unknown option {flag}");
            }
            let code = scour::sim::run_hash_cli(&args.0, json, max)?;
            if code != 0 {
                std::process::exit(code);
            }
        }
        "sim-compile" => {
            if args.has("--list-defaults") {
                print!("{}", scour::sim::build::defaults_text());
                return Ok(());
            }
            let out = args.take("-o").context("missing -o OUT")?;
            let exclude_files = args.take_all("--exclude").into_iter().map(PathBuf::from).collect();
            let default_exclude = !args.has("--no-default-exclude");
            if let Some(flag) = args.0.iter().find(|a| a.starts_with("--")) {
                bail!("unknown option {flag}");
            }
            let feeds = args.0.iter().map(|a| scour::sim::build::FeedSpec::parse(a)).collect::<Result<Vec<_>>>()?;
            let t = Instant::now();
            let opts = scour::sim::build::CompileOptions { feeds, exclude_files, default_exclude };
            let compiled = scour::sim::build::compile(&opts, &PathBuf::from(&out))?;
            eprint!("{}", scour::sim::build::summary(&compiled, &out));
            eprintln!("Similarity compile took {:.1}s; peak memory {}", t.elapsed().as_secs_f64(), memstats());
        }
        "ml-compile" => {
            let out = args.take("-o").context("missing -o OUT.scml")?;
            let meta = args.take("--meta").unwrap_or_else(|| "scour-ml v3 (Apache-2.0)".to_string());
            let v3_manifest = args.take("--v3-manifest");
            let raw_specs = args.take_all("--model");
            if let Some(flag) = args.0.iter().find(|a| a.starts_with("--")) {
                bail!("unknown option {flag}");
            }
            let t = Instant::now();
            let out_p = PathBuf::from(&out);
            let bytes = if let Some(mp) = v3_manifest {
                scour::ml::compile_v3_manifest(&PathBuf::from(&mp), &out_p)?
            } else {
                let mut specs = Vec::new();
                for s in raw_specs.iter().chain(args.0.iter()) {
                    specs.push(scour::ml::CompileSpec::parse(s)?);
                }
                scour::ml::compile_bundle(&specs, &meta, &out_p)?
            };
            let loaded = scour::ml::MlBundle::load_file(&out_p)?;
            eprintln!(
                "Compiled {} -> {} ({:.1} KiB, blake3 {}) in {:.2}s",
                loaded.summary(),
                out,
                bytes as f64 / 1024.0,
                &scour::cvd::hex(&loaded.blake3)[..16],
                t.elapsed().as_secs_f64()
            );
        }
        "ml-score" => {
            let dbp = args.take("--ml-db").or_else(|| args.take("--db"));
            let json = args.has("--json");
            let dump_features = args.has("--dump-features");
            let v2_features = args.has("--v2");
            if let Some(flag) = args.0.iter().find(|a| a.starts_with("--")) {
                bail!("unknown option {flag}");
            }
            if args.0.is_empty() {
                bail!("ml-score requires one or more FILE arguments");
            }
            let bundle = match dbp {
                Some(p) => Some(scour::ml::MlBundle::load_file(&PathBuf::from(p))?),
                None => None,
            };
            let mut any_malicious = false;
            for path in &args.0 {
                let data = std::fs::read(path).with_context(|| format!("reading {path}"))?;
                if dump_features {
                    let feats = if scour::ml::pe::classify_pe(&data).is_some() {
                        let mut f = scour::ml::pe::extract_pe_features(&data).0;
                        if v2_features {
                            scour::ml::features::append_v2_pe_derived(&mut f);
                        }
                        f
                    } else if scour::ml::script_feat::looks_like_script(&data) {
                        let dim = if v2_features {
                            scour::ml::script_feat::SCRIPT_V2_DIM
                        } else {
                            scour::ml::script_feat::SCRIPT_V1_DIM
                        };
                        scour::ml::script_feat::extract_script_features_dim(&data, dim)
                    } else if v2_features {
                        scour::ml::features::extract_generic_v2(&data)
                    } else {
                        scour::ml::features::extract_generic(&data)
                    };
                    let mut line = String::with_capacity(feats.len() * 8);
                    line.push('[');
                    for (i, v) in feats.iter().enumerate() {
                        if i > 0 { line.push(','); }
                        use std::fmt::Write;
                        let _ = write!(&mut line, "{v}");
                    }
                    line.push(']');
                    println!("{line}");
                    continue;
                }
                let eval_rep = match bundle.as_ref() {
                    Some(b) => scour::ml::evaluate_file(b, &data, None),
                    None => scour::ml::evaluate_embedded_script(&data)
                    .or_else(|| scour::ml::evaluate_embedded_byte_cnn(&data)),
                };
                match eval_rep {
                    Some(rep) => {
                        if rep.malicious { any_malicious = true; }
                        if json {
                            println!("{}", scour::ml::format_score_json(path, Some(&rep)));
                        } else {
                            let label = if rep.malicious { "MALICIOUS" } else if rep.suspicious { "SUSPICIOUS" } else { "CLEAN" };
                            let gz = if rep.grayzone_signals.is_empty() {
                                String::new()
                            } else {
                                format!(" gz=[{}]", rep.grayzone_signals.join(", "))
                            };
                            println!(
                                "{path}: {label} {} score={:.4} (thr={:.2}/{:.2}, {} us) [{}]{gz}",
                                rep.indicator,
                                rep.score,
                                rep.threshold_report,
                                rep.threshold_alert,
                                rep.elapsed_us,
                                rep.signals_summary()
                            );
                        }
                    }
                    None => {
                        if json {
                            println!("{}", scour::ml::format_score_json(path, None));
                        } else {
                            println!("{path}: UNSUPPORTED (pass --ml-db FILE.scml for binary specialists)");
                        }
                    }
                }
            }
            if any_malicious {
                std::process::exit(1);
            }
        }
        "edr" => {
            let json = args.has("--json");
            let all_users = args.has("--all-users");
            let enforce = args.has("--enforce");
            let gate = args.has("--gate");
            let scan_procs = args.has("--scan-procs");
            let memscan_pid = args.take("--memscan");
            let freeze_pid = args.take("--freeze");
            let resume_pid = args.take("--resume");
            let kill_pid = args.take("--kill");
            let dbp = args.take("--db");
            let ml_dbp = args.take("--ml-db");

            if let Some(p) = freeze_pid {
                let pid: u32 = p.parse().context("bad --freeze PID")?;
                let msg = scour::edr::control_process(pid, "freeze")?;
                println!("{msg}");
                return Ok(());
            }
            if let Some(p) = resume_pid {
                let pid: u32 = p.parse().context("bad --resume PID")?;
                let msg = scour::edr::control_process(pid, "resume")?;
                println!("{msg}");
                return Ok(());
            }
            if let Some(p) = kill_pid {
                let pid: u32 = p.parse().context("bad --kill PID")?;
                let msg = scour::edr::control_process(pid, "kill")?;
                println!("{msg}");
                return Ok(());
            }
            if let Some(p) = memscan_pid {
                let pid: u32 = p.parse().context("bad --memscan PID")?;
                let db_path = dbp.context("--memscan requires --db FILE.scdb")?;
                let db = db::Db::open(&PathBuf::from(db_path))?;
                let ml = ml_dbp
                    .map(|mp| scour::ml::MlBundle::load_file(&PathBuf::from(mp)))
                    .transpose()?;
                let ml_ref: Option<&scour::ml::MlBundle> = match ml.as_ref() { Some(b) => Some(b), None => scour::ml::embedded_script_bundle() };
                let hits = scour::edr::scan_process_memory(pid, &db, ml_ref)?;
                if json {
                    let arr = hits.iter().map(|h| h.to_json()).collect::<Vec<_>>().join(",");
                    println!("{{\"pid\":{pid},\"hits\":[{arr}]}}");
                } else if hits.is_empty() {
                    println!("PID {pid}: CLEAN (no malicious unpacked memory segments detected)");
                } else {
                    for h in &hits {
                        println!(
                            "PID {} ({}) region={} bytes={} matches={:?} ml={:?}",
                            h.pid, h.comm, h.region, h.bytes_scanned, h.matches, h.ml_score
                        );
                    }
                    std::process::exit(1);
                }
                return Ok(());
            }
            if gate {
                let db_path = dbp.context("--gate requires --db FILE.scdb")?;
                let db = db::Db::open(&PathBuf::from(db_path))?;
                let ml = ml_dbp
                    .map(|mp| scour::ml::MlBundle::load_file(&PathBuf::from(mp)))
                    .transpose()?;
                let mounts: Vec<PathBuf> = if args.0.is_empty() {
                    vec![PathBuf::from("/")]
                } else {
                    args.0.iter().map(PathBuf::from).collect()
                };
                scour::edr::run_fanotify_gate(&db, ml.as_ref(), &mounts, enforce)?;
                return Ok(());
            }
            let _ = scan_procs; // default action when no sub-mode is passed
            let findings = scour::edr::scan_process_tree(all_users);
            if json {
                let arr = findings.iter().map(|f| f.to_json()).collect::<Vec<_>>().join(",");
                println!("[{arr}]");
            } else if findings.is_empty() {
                println!("Process tree audit: CLEAN (0 suspicious process lineages)");
            } else {
                for f in &findings {
                    println!(
                        "PID {:>6} (PPID {:>6}, {}) score={:>3} state={} signals=[{}] cmd={}",
                        f.pid,
                        f.ppid,
                        f.comm,
                        f.score,
                        f.state,
                        f.signals.join("; "),
                        f.cmdline
                    );
                }
                std::process::exit(1);
            }
        }
        "detonate" => {
            let dbp = args.take("--db");
            let ml_dbp = args.take("--ml-db");
            let timeout_ms: u64 = args
                .take("--timeout-ms")
                .map(|v| v.parse())
                .transpose()
                .context("bad --timeout-ms")?
                .unwrap_or(500);
            let json = args.has("--json");
            if let Some(flag) = args.0.iter().find(|a| a.starts_with("--")) {
                bail!("unknown option {flag}");
            }
            let target = args.0.first().context("detonate requires FILE")?;
            let db = dbp.map(|p| db::Db::open(&PathBuf::from(p))).transpose()?;
            let ml = ml_dbp
                .map(|p| scour::ml::MlBundle::load_file(&PathBuf::from(p)))
                .transpose()?;
            let ml_ref: Option<&scour::ml::MlBundle> = match ml.as_ref() { Some(b) => Some(b), None => scour::ml::embedded_script_bundle() };
            let rep = scour::detonate::detonate_file(&PathBuf::from(target), timeout_ms, db.as_ref(), ml_ref)?;
            if json {
                println!("{}", rep.to_json());
            } else {
                println!(
                    "Detonation verdict: {} (score={}, {} ms, backend={}, timed_out={})",
                    rep.verdict.to_uppercase(),
                    rep.score,
                    rep.elapsed_ms,
                    rep.sandbox_backend,
                    rep.timed_out
                );
                if !rep.honey_touched.is_empty() {
                    println!("  Honey files touched : {}", rep.honey_touched.join(", "));
                }
                if !rep.network_attempts.is_empty() {
                    println!("  Network attempts    : {}", rep.network_attempts.join(", "));
                }
                if !rep.exec_spawns.is_empty() {
                    println!("  Child executions    : {}", rep.exec_spawns.join(", "));
                }
                if !rep.dropped_files.is_empty() {
                    println!("  Dropped artifacts   : {}", rep.dropped_files.join(", "));
                }
                if !rep.dropped_hits.is_empty() {
                    println!("  Drop scan hits      : {}", rep.dropped_hits.join(", "));
                }
                for r in &rep.signals {
                    println!("  - {r}");
                }
            }
            if rep.verdict == "malicious" {
                std::process::exit(1);
            }
        }
        "posture" => {
            let offline = args.has("--offline");
            let json = args.has("--json");
            let allow_net = args.has("--allow-network");
            if let Some(svc) = args.take("--dropin") {
                print!("{}", scour::posture::generate_systemd_dropin(&svc, allow_net));
                return Ok(());
            }
            let rep = scour::posture::audit_posture(!offline);
            if json {
                println!("{}", rep.to_json());
            } else {
                println!(
                    "Posture Audit: {} packages inspected (osv_checked={}), {} vulnerable, {} listening sockets, {} hygiene issues",
                    rep.scanned_packages,
                    rep.osv_checked,
                    rep.vulnerable_packages.len(),
                    rep.listening_ports.len(),
                    rep.hygiene_issues.len()
                );
                for v in &rep.vulnerable_packages {
                    println!("  [CVE] {} {} -> {} | patch: {}", v.package, v.version, v.vuln_ids.join(", "), v.patch_cmd);
                }
                for h in &rep.hygiene_issues {
                    println!("  [{}] {}: {} -> {}", h.severity.to_uppercase(), h.title, h.detail, h.remediation);
                }
                if !rep.virtual_patches.is_empty() {
                    println!("Virtual Patch recommendations:");
                    for vp in &rep.virtual_patches {
                        println!("  - {vp}");
                    }
                }
            }
        }
        "confine" => {
            let profile = args.take("--profile").unwrap_or_else(|| "strict".into());
            let mut cmd_args = args.0;
            if cmd_args.first().is_some_and(|a| a == "--") {
                cmd_args.remove(0);
            }
            if cmd_args.is_empty() {
                bail!("usage: scour confine --profile reader|media|browser|builder|strict -- CMD [ARGS...]");
            }
            scour::posture::confine_and_exec(&profile, &cmd_args)?;
        }
        "shield" => {
            let json = args.has("--json");
            let no_net = args.has("--no-net");
            let profile = args.take("--profile").unwrap_or_else(|| "vault".into());
            let extra_deny: Vec<PathBuf> = args.take_all("--deny").into_iter().map(PathBuf::from).collect();
            let sub = args.0.first().map(|s| s.as_str()).unwrap_or("");
            match sub {
                "list" | "status" => {
                    let inv = scour::shield::list_shield_apps();
                    if json {
                        println!("{}", inv.to_json());
                    } else {
                        println!(
                            "Vault Shield: supported={} (Landlock ABI v{}, {} protected vault/persistence rules)",
                            inv.supported, inv.landlock_abi, inv.vault_rules
                        );
                        for app in &inv.apps {
                            println!(
                                "  [{}] {:12} {:26} ({})",
                                if app.shielded { "SHIELDED" } else { "   off  " },
                                app.id,
                                app.name,
                                app.desktop_id
                            );
                        }
                    }
                }
                "enable" | "disable" => {
                    let enable = sub == "enable";
                    let app = args.0.get(1).context("usage: scour shield enable|disable APP")?;
                    let status = scour::shield::set_app_shield(app, enable, None)?;
                    if json {
                        println!(
                            "{{\"id\":{},\"desktop_id\":{},\"shielded\":{}}}",
                            scour::http::json_escape(&status.id),
                            scour::http::json_escape(&status.desktop_id),
                            status.shielded
                        );
                    } else {
                        println!(
                            "{} Vault Shield for {} ({})",
                            if status.shielded { "Enabled" } else { "Disabled" },
                            status.name,
                            status.desktop_id
                        );
                    }
                }
                _ => {
                    let mut cmd_args = args.0;
                    if let Some(pos) = cmd_args.iter().position(|a| a == "--") {
                        cmd_args.drain(..=pos);
                    }
                    if cmd_args.is_empty() {
                        bail!("usage: scour shield [list|enable APP|disable APP] | [--profile vault|viewer] [--no-net] -- CMD [ARGS...]");
                    }
                    scour::shield::shield_and_exec(&profile, &extra_deny, no_net, &cmd_args)?;
                }
            }
        }
        "sanitize" => {
            let out_path = args.take("-o").or_else(|| args.take("--output")).map(PathBuf::from);
            let strict = args.has("--strict");
            let strip_prompts = !args.has("--no-strip-prompts");
            let json = args.has("--json");
            if let Some(flag) = args.0.iter().find(|a| a.starts_with("--")) {
                bail!("unknown option {flag}");
            }
            let target = args.0.first().context("usage: scour sanitize [-o OUT] [--strict] [--json] FILE")?;
            let data = std::fs::read(target).with_context(|| format!("reading {target}"))?;
            let opts = scour::cdr::CdrOptions { strip_prompts, strict };
            let res = scour::cdr::sanitize(&data, &opts)?;
            let orig_h = blake3::hash(&data).to_hex().to_string();
            let san_h = blake3::hash(&res.sanitized).to_hex().to_string();
            if let Some(outp) = &out_path {
                std::fs::write(outp, &res.sanitized)
                    .with_context(|| format!("writing sanitized file {}", outp.display()))?;
            }
            if json {
                println!("{}", res.summary_json(&orig_h, &san_h));
            } else {
                println!(
                    "CDR [{}]: {} -> {} bytes (modified={}) actions=[{}] prompt_score={:.3} alert={}",
                    res.format,
                    res.original_len,
                    res.sanitized.len(),
                    res.modified,
                    res.actions.join(", "),
                    res.prompt_report.score,
                    res.prompt_report.alert
                );
                if let Some(outp) = out_path {
                    println!("Saved sanitized output -> {}", outp.display());
                }
            }
        }
        "byte-cnn" | "byte_cnn" | "malconv" => {
            let model_path = args.take("--model");
            let json = args.has("--json");
            if let Some(flag) = args.0.iter().find(|a| a.starts_with("--")) {
                bail!("unknown option {flag}");
            }
            if args.0.is_empty() {
                bail!("usage: scour byte-cnn [--model FILE.scnn] [--json] FILE...");
            }
            let loaded_ext = match model_path {
                Some(p) => Some(scour::ml::byte_cnn::ByteCnnModel::load_file(&PathBuf::from(p))?),
                None => None,
            };
            let cnn = match loaded_ext.as_ref() {
                Some(m) => m,
                None => scour::ml::embedded_byte_cnn()
                    .context("embedded MalConv-Nano .scnn model failed to load")?,
            };
            let mut any_malicious = false;
            for path in &args.0 {
                let data = std::fs::read(path).with_context(|| format!("reading {path}"))?;
                let rep = cnn.evaluate(&data);
                if rep.malicious {
                    any_malicious = true;
                }
                if json {
                    println!(
                        "{{\"path\":{},\"byte_cnn\":{}}}",
                        scour::http::json_escape(path),
                        rep.to_json()
                    );
                } else {
                    let label = if rep.malicious {
                        "MALICIOUS"
                    } else if rep.suspicious {
                        "SUSPICIOUS"
                    } else {
                        "CLEAN"
                    };
                    println!(
                        "{path}: {label} MalConv-Nano score={:.4} (logit={:+.3}, top={} [H={:.3} E={:.3} T={:.3}], ep=0x{:x}, {} us)",
                        rep.score,
                        rep.logit,
                        rep.top_region,
                        rep.region_scores[0],
                        rep.region_scores[1],
                        rep.region_scores[2],
                        rep.entry_offset,
                        rep.elapsed_us,
                    );
                }
            }
            if any_malicious {
                std::process::exit(1);
            }
        }
        "emu" => {
            let max_insns = args.take("--max-insns").and_then(|v| v.parse::<usize>().ok()).unwrap_or(50_000);
            let json = args.has("--json");
            let target = args.0.first().context("usage: scour emu [--max-insns N] [--json] FILE")?;
            let data = std::fs::read(target).with_context(|| format!("reading {target}"))?;
            let rep = scour::ml::micro_emu::emulate_x86_64(&data, max_insns);
            if json {
                println!("{}", rep.to_json());
            } else {
                println!(
                    "Micro-Emu: {} insns, {} writes, unpacked {} bytes in {} us ({})",
                    rep.instructions,
                    rep.mem_writes,
                    rep.unpacked_bytes.len(),
                    rep.elapsed_us,
                    rep.halted_reason
                );
                for ioc in &rep.suspicious_iocs {
                    println!("  IOC: {ioc}");
                }
            }
        }
        "netgraph" => {
            let json = args.has("--json");
            let snap = scour::net_graph::snapshot_attack_graph(
                "monitor",
                &std::collections::HashSet::new(),
                &std::collections::HashSet::new(),
            );
            if json {
                println!("{}", snap.to_json());
            } else {
                println!(
                    "Attack Graph: {} outbound connections ({} flagged) | sensor={} kernel={} btf={} bpf_lsm={} cap_bpf={}",
                    snap.total_connections,
                    snap.flagged_connections,
                    snap.ebpf.active_sensor,
                    snap.ebpf.kernel_release,
                    snap.ebpf.btf_available,
                    snap.ebpf.bpf_lsm_enabled,
                    snap.ebpf.cap_bpf,
                );
                for c in snap.connections.iter().take(20) {
                    println!(
                        "  [risk={:3}] {}({}) <- {}({}) {} -> {}:{} [{}] {:?}",
                        c.risk_score, c.comm, c.pid, c.parent_comm, c.ppid, c.proto, c.remote_addr, c.remote_port, c.policy_action, c.risk_signals
                    );
                }
            }
        }
        "sensor" => {
            let db_path = args.take("--db").map(PathBuf::from).context("scour sensor requires --db FILE.scdb")?;
            let ml_db_path = args.take("--ml-db").map(PathBuf::from);
            let sock = args
                .take("--socket")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/run/scour-sensor/sensor.sock"));
            let enforce = args.has("--enforce");
            let mounts: Vec<PathBuf> = args.take_all("--mount").into_iter().map(PathBuf::from).collect();
            let db = scour::db::Db::open(&db_path)?;
            let ml = ml_db_path.and_then(|p| scour::ml::MlBundle::load_file(&p).ok());
            scour::edr::run_kernel_sensor(&db, ml.as_ref(), &mounts, &sock, enforce)?;
        }
        "native-host" => {
            #[cfg(not(feature = "endpoint"))]
            bail!("this scour binary was built without the 'endpoint' feature");
            #[cfg(feature = "endpoint")]
            {
                if let Some(ep) = args.take("--endpoint").or_else(|| args.take("--socket")) {
                    if let Some(sock) = ep.strip_prefix("unix://") {
                        // SAFETY: single-threaded startup before native-host loop spawns anything
                        unsafe { std::env::set_var("SCOUR_AGENT_SOCKET", sock) };
                    } else if ep.starts_with("http://") || ep.starts_with("https://") {
                        unsafe { std::env::set_var("SCOUR_AGENT_URL", ep) };
                    } else {
                        unsafe { std::env::set_var("SCOUR_AGENT_SOCKET", ep) };
                    }
                }
                scour::native_host::run_native_host()?;
            }
        }
        "ai-model" => {
            let json = args.has("--json");
            let sub = args.0.first().map(|s| s.as_str()).unwrap_or("list");
            match sub {
                "list" => {
                    if json {
                        println!("{}", scour::soc::list_ai_models_json());
                    } else {
                        let dir = scour::soc::ai_models_dir();
                        println!("Optional Local AI Analyst Models ({}):", dir.display());
                        for m in scour::soc::AI_MODEL_PRESETS {
                            let inst = dir.join(m.filename).is_file();
                            println!(
                                "  [{}] {:20} {:4} MB | {} | {} | {}",
                                if inst { "INSTALLED" } else { "available" },
                                m.id,
                                m.size_mb,
                                m.cpu_tok_s,
                                m.license,
                                m.summary
                            );
                        }
                    }
                }
                "download" => {
                    let id = args.0.get(1).context("usage: scour ai-model download lfm2.5-1.2b|qwen2.5-coder-1.5b")?;
                    eprintln!("Downloading optional local AI analyst model {id}...");
                    let path = scour::soc::download_ai_model(id)?;
                    if json {
                        println!("{{\"ok\":true,\"id\":{},\"path\":{}}}", scour::http::json_escape(id), scour::http::json_escape(&path.display().to_string()));
                    } else {
                        println!("Installed {id} -> {}", path.display());
                    }
                }
                "remove" => {
                    let id = args.0.get(1).context("usage: scour ai-model remove ID")?;
                    let removed = scour::soc::remove_ai_model(id)?;
                    if json {
                        println!("{{\"ok\":true,\"id\":{},\"removed\":{removed}}}", scour::http::json_escape(id));
                    } else {
                        println!("Removed {id}: {removed}");
                    }
                }
                "serve" | "start-server" => {
                    let id = args.0.get(1).map(|s| s.as_str());
                    let ep = scour::soc::start_warm_llama_server(id)?;
                    println!("Started warm llama-server at {ep}");
                }
                "stop-server" => {
                    let stopped = scour::soc::stop_warm_llama_server();
                    println!("Stopped warm llama-server: {stopped}");
                }
                other => bail!("unknown ai-model subcommand {other:?} (use list|download|remove|serve|stop-server)"),
            }
        }
        "vaccine" => {
            let out_dir = args.take("--out-dir").map(PathBuf::from);
            let reason = args.take("--reason").unwrap_or_else(|| "Manual zero-day immunization".into());
            let verify = !args.has("--no-verify");
            let json = args.has("--json");
            if let Some(flag) = args.0.iter().find(|a| a.starts_with("--")) {
                bail!("unknown option {flag}");
            }
            let target = args.0.first().context("vaccine requires FILE")?;
            let data = std::fs::read(target).with_context(|| format!("reading {target}"))?;
            let art = scour::vaccine::synthesize_vaccine(&data, &reason, out_dir.as_deref(), verify)?;
            if json {
                println!("{}", art.to_json());
            } else {
                println!(
                    "Vaccine {}: {} anchors, verified_zero_fp={} ({} clean binaries verified)",
                    art.rule_name,
                    art.anchors,
                    art.verified_zero_fp,
                    art.clean_corpus_checked
                );
                if let Some(sp) = &art.saved_path {
                    println!("Saved: {}", sp.display());
                }
                println!("\n{}", art.yara_rule);
            }
            if !art.verified_zero_fp {
                std::process::exit(1);
            }
        }
        "soc" => {
            let llm_url = args
                .take("--llm-url")
                .or_else(|| std::env::var("SCOUR_AI_URL").ok().filter(|s| !s.trim().is_empty()));
            let llm_model = args
                .take("--llm-model")
                .or_else(|| std::env::var("SCOUR_AI_MODEL").ok().filter(|s| !s.trim().is_empty()));
            let json = args.has("--json");
            let ml_dbp = args.take("--ml-db");
            let matches_arg = args.take_all("--match");
            if let Some(flag) = args.0.iter().find(|a| a.starts_with("--")) {
                bail!("unknown option {flag}");
            }
            let target = args.0.first().context("soc requires FILE")?;
            let data = std::fs::read(target).with_context(|| format!("reading {target}"))?;
            let kind = scour::filetype::detect(&data);
            let detected_type = scour::filetype::detected_label(&data, kind).to_string();
            let ml_rep = match ml_dbp {
                Some(p) => scour::ml::MlBundle::load_file(&PathBuf::from(p))
                    .ok()
                    .and_then(|b| scour::ml::evaluate_file(&b, &data, Some(kind))),
                None => scour::ml::evaluate_embedded_script(&data)
                    .or_else(|| scour::ml::evaluate_embedded_byte_cnn(&data)),
            };
            let mut matches = matches_arg;
            let ml_summary = ml_rep.map(|r| {
                if r.malicious && !matches.iter().any(|m| m == &r.indicator) {
                    matches.push(r.indicator.clone());
                }
                format!("{} score={:.3} [{}]", r.indicator, r.score, r.signals_summary())
            });
            let head = &data[..data.len().min(3072)];
            let printable = head
                .iter()
                .filter(|&&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..0x7f).contains(&b))
                .count();
            let snippet = (!head.is_empty() && printable * 100 / head.len() >= 75)
                .then(|| String::from_utf8_lossy(head).into_owned());
            let dossier = scour::soc::analyze_incident(&scour::soc::SocRequest {
                path: target.clone(),
                detected_type,
                matches,
                ml_summary,
                snippet,
                llm_url,
                llm_model,
            });
            if json {
                println!("{}", dossier.to_json());
            } else {
                println!("=== Scour SOC Threat Dossier [{}] ===", dossier.severity.to_uppercase());
                println!("{}\n", dossier.summary);
                println!("MITRE ATT&CK Tactics:");
                for t in &dossier.mitre_tactics {
                    println!("  - {t}");
                }
                println!("\nRecommended Actions:");
                for r in &dossier.recommendations {
                    println!("  - {r}");
                }
                if let Some(llm) = &dossier.llm_analysis {
                    println!("\nLocal AI Analyst ({}):\n{llm}", dossier.llm_model.as_deref().unwrap_or("local"));
                }
            }
        }
        "qr" => {
            let json = args.has("--json");
            if args.0.is_empty() {
                bail!("scour qr requires at least one image FILE");
            }
            for p in &args.0 {
                let bytes = std::fs::read(p).with_context(|| format!("reading {p}"))?;
                let payloads = scour::qr::decode_qr_from_bytes(&bytes);
                if json {
                    let items: Vec<String> = payloads
                        .iter()
                        .map(|q| {
                            format!(
                                "{{\"version\":{},\"ec_level\":{},\"text\":{}}}",
                                q.version,
                                scour::http::json_escape(q.ec_level),
                                scour::http::json_escape(&q.text)
                            )
                        })
                        .collect();
                    println!("{{\"path\":{},\"qr_codes\":[{}]}}", scour::http::json_escape(p), items.join(","));
                } else if payloads.is_empty() {
                    println!("{p}: no QR code detected");
                } else {
                    for q in payloads {
                        println!("{p}: [QR v{}-{}] {}", q.version, q.ec_level, q.text);
                    }
                }
            }
        }
        "ci-check" => {
            let db_path = args.take("--db").map(PathBuf::from);
            let ml_db_path = args.take("--ml-db").map(PathBuf::from);
            let git_diff_base = args.take("--git-diff");
            let sarif_out = args.take("--sarif").map(PathBuf::from);
            let fail_on_prompt = !args.has("--no-fail-prompt");
            let fail_on_bidi = !args.has("--no-fail-bidi");
            let paths: Vec<PathBuf> = if args.0.is_empty() && git_diff_base.is_none() {
                vec![PathBuf::from(".")]
            } else {
                args.0.iter().map(PathBuf::from).collect()
            };
            let rep = scour::ci::run_ci_check(&scour::ci::CiOptions {
                db_path,
                ml_db_path,
                git_diff_base,
                fail_on_prompt,
                fail_on_bidi,
                paths,
            })?;
            if let Some(sp) = sarif_out {
                std::fs::write(&sp, rep.to_sarif_json())
                    .with_context(|| format!("writing SARIF to {}", sp.display()))?;
                eprintln!("scour ci-check: wrote SARIF 2.1.0 report to {}", sp.display());
            }
            for f in &rep.findings {
                println!(
                    "{}:{}: [{}] {}: {}",
                    f.path,
                    f.line,
                    f.level.to_uppercase(),
                    f.rule_id,
                    f.message
                );
            }
            eprintln!(
                "scour ci-check: scanned {} file(s), {} finding(s)",
                rep.files_scanned,
                rep.findings.len()
            );
            if rep.has_errors() {
                std::process::exit(1);
            }
        }
        "url" => {
            let dbp = args.take("--db").context("missing --db FILE")?;
            let json = args.has("--json");
            let explain = args.has("--explain");
            if let Some(flag) = args.0.iter().find(|a| a.starts_with("--")) {
                bail!("unknown option {flag}");
            }
            let code = scour::url::run_cli(&PathBuf::from(dbp), json, explain, &args.0)?;
            if code != 0 {
                std::process::exit(code);
            }
        }
        "scan" => {
            let dbp = args.take("--db").context("missing --db FILE")?;
            let threads = match args.take("--threads") {
                Some(v) => v.parse::<usize>()?.max(1),
                None => std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4),
            };
            let allmatch = args.has("--allmatch");
            let quiet = args.has("--quiet") || std::env::var_os("SCOUR_QUIET").is_some();
            let url_db_path = args.take("--url-db").map(PathBuf::from);
            let url_policy = args.take("--url-policy").map(|v| scour::url::extract::Policy::parse(&v)).transpose()?.unwrap_or_default();
            let url_heuristics = args.take("--url-heuristics").map(|v| scour::url::extract::Policy::parse(&v)).transpose()?.unwrap_or_default();
            let sim_db_path = args.take("--sim-db").map(PathBuf::from);
            let sim_opts = scour::sim::MatchOptions {
                policy: args.take("--sim-policy").map(|v| scour::sim::parse_policy(&v)).transpose()?.unwrap_or_default(),
                tlsh_max: args.take("--sim-tlsh-max").map(|v| scour::sim::parse_tlsh_max(&v)).transpose()?,
                ssdeep_min: args.take("--sim-ssdeep-min").map(|v| scour::sim::parse_ssdeep_min(&v)).transpose()?,
                budget: args.take("--sim-budget").map(|v| scour::sim::parse_budget(&v)).transpose()?.unwrap_or(scour::sim::DEFAULT_BUDGET),
            };
            let ml_db_path = args.take("--ml-db").map(PathBuf::from);
            let ml_policy = args.take("--ml-policy").map(|v| scour::ml::parse_policy(&v)).transpose()?.unwrap_or_default();
            let show_hashes = args.has("--hashes");
            let explain_heur = args.has("--explain-heuristics");
            let file_heuristics = match args.take("--file-heuristics").map(|v| scour::heur::parse_policy(&v)).transpose()?.unwrap_or_default() {
                scour::url::extract::Policy::Off if explain_heur => scour::url::extract::Policy::Report,
                p => p,
            };
            let tmpdir = args
                .take("--tmpdir")
                .map(PathBuf::from)
                .or_else(|| std::env::var_os("TMPDIR").map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from("/var/tmp"));
            let mut limits = engine::Limits::default();
            args.apply_limits(&mut limits)?;
            limits.file_heuristics = file_heuristics;

            let t = Instant::now();
            let db = db::Db::open(&PathBuf::from(dbp))?;
            let url_db = match &url_db_path {
                Some(p) if url_policy != scour::url::extract::Policy::Off => Some(scour::url::db::UrlDb::open(p)?),
                _ => None,
            };
            let sim_db = match &sim_db_path {
                Some(p) if sim_opts.policy != scour::url::extract::Policy::Off => Some(scour::sim::db::SimDb::open(p)?),
                _ => None,
            };
            let ml_db = match &ml_db_path {
                Some(p) if ml_policy != scour::url::extract::Policy::Off => Some(scour::ml::MlBundle::load_file(p)?),
                _ => None,
            };
            if let Some(m) = &ml_db {
                eprintln!("ML zero-day bundle: {} ({}, policy {})", m.summary(), m.metadata, ml_policy.name());
            }
            if let Some(d) = &sim_db {
                let (m, i, t, s) = d.counts();
                eprintln!("Similarity database: {i} import hashes, {t} TLSH, {s} ssdeep from {m} samples; {}", sim_opts.thresholds(d).describe());
            }
            let load = t.elapsed();
            if limits.skip_unsized_hashes {
                eprintln!("scour: --skip-unsized-hashes: {} hash signatures without a file size disabled", db.unsized_hash_sigs());
            }

            // Walk paths to build file list
            let mut file_list: Vec<PathBuf> = Vec::new();
            let total_errors = AtomicU64::new(0);
            let mut stack: Vec<PathBuf> = args.0.iter().map(PathBuf::from).collect();
            stack.reverse();
            while let Some(p) = stack.pop() {
                let md = match std::fs::symlink_metadata(&p) {
                    Ok(m) => m,
                    Err(e) => {
                        total_errors.fetch_add(1, Ordering::Relaxed);
                        println!("{}: {e} ERROR", p.display());
                        continue;
                    }
                };
                if md.is_dir() {
                    match std::fs::read_dir(&p) {
                        Ok(rd) => {
                            let mut v: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
                            v.sort_by(|a, b| b.cmp(a));
                            stack.extend(v);
                        }
                        Err(e) => {
                            total_errors.fetch_add(1, Ordering::Relaxed);
                            println!("{}: {e} ERROR", p.display());
                        }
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
            let total_listed = AtomicU64::new(0);
            let total_suspicious = AtomicU64::new(0);
            let total_similar = AtomicU64::new(0);
            let total_heur = AtomicU64::new(0);
            let slowest: Mutex<(Duration, String)> = Mutex::new((Duration::ZERO, String::new()));
            // per file: standard output lines and standard error lines (heuristic reports)
            type FileLines = (usize, Vec<String>, Vec<String>);
            let outputs: Mutex<Vec<FileLines>> = Mutex::new(Vec::with_capacity(file_list.len()));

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
                        let mut elines = Vec::new();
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
                                if let Some(u) = &url_db {
                                    scanner.check_urls(u, url_policy);
                                    scanner.set_url_heuristics(url_heuristics);
                                }
                                if let Some(s) = &sim_db {
                                    scanner.check_similarity(s, sim_opts);
                                }
                                if let Some(m) = &ml_db {
                                    scanner.check_ml(m, ml_policy);
                                }
                                let mut hits: Vec<String> = if allmatch {
                                    scanner.scan_all(slice)
                                } else {
                                    scanner.scan(slice).into_iter().collect()
                                };
                                let sim_report = scanner.take_sim_report();
                                if let Some(r) = &sim_report {
                                    scour::sim::apply_alerts(r, &mut hits, allmatch);
                                }
                                let ml_report = scanner.take_ml_report();
                                if let Some(r) = &ml_report {
                                    scour::ml::apply_alerts(r, ml_policy, &mut hits, allmatch);
                                }
                                if !hits.is_empty() {
                                    total_found.fetch_add(1, Ordering::Relaxed);
                                    for name in hits {
                                        lines.push(format!("{}: {name} FOUND", p.display()));
                                    }
                                } else if !quiet {
                                    lines.push(format!("{}: OK", p.display()));
                                }
                                if let Some(r) = &ml_report
                                    && r.suspicious
                                    && ml_policy == scour::url::extract::Policy::Report
                                {
                                    elines.push(format!(
                                        "{}: {} SUSPICIOUS (score {:.4}, {})",
                                        p.display(),
                                        r.indicator,
                                        r.score,
                                        r.signals_summary()
                                    ));
                                }
                                // In alert mode the names are detections (FOUND); report mode lists the links.
                                let phishing = scanner.take_phishing();
                                if limits.phishing == scour::url::extract::Policy::Report {
                                    for f in phishing.iter().take(scour::url::phish::MAX_FINDINGS) {
                                        lines.push(format!("{}: {} PHISHING real {} shown {}", p.display(), f.name, f.real, f.display));
                                    }
                                }
                                if let Some(r) = scanner.take_url_report() {
                                    if r.listed > 0 {
                                        total_listed.fetch_add(1, Ordering::Relaxed);
                                    }
                                    if r.suspicious > 0 {
                                        total_suspicious.fetch_add(1, Ordering::Relaxed);
                                    }
                                    lines.extend(r.text_lines(&p.display().to_string()));
                                }
                                if let Some(r) = scanner.take_heur_report() {
                                    let path = p.display().to_string();
                                    // on standard error: standard output keeps the PATH: OK / FOUND lines
                                    if let Some(l) = r.text_line(&path) {
                                        total_heur.fetch_add(1, Ordering::Relaxed);
                                        elines.push(l);
                                    }
                                    if explain_heur {
                                        lines.extend(r.explain_lines(&path));
                                    }
                                }
                                let mut sim_hashes = None;
                                if let Some(r) = sim_report {
                                    if !r.findings.is_empty() {
                                        total_similar.fetch_add(1, Ordering::Relaxed);
                                    }
                                    lines.extend(r.text_lines(&p.display().to_string()));
                                    sim_hashes = Some(r);
                                }
                                if show_hashes {
                                    lines.push(scour::sim::Hashes::compute_with(slice, sim_hashes.as_ref()).scan_line(&p.display().to_string()));
                                }
                            }
                            Err(e) => {
                                total_errors.fetch_add(1, Ordering::Relaxed);
                                lines.push(format!("{}: {e} ERROR", p.display()));
                            }
                        }
                        let el = ft.elapsed();
                        {
                            let mut sl = slowest.lock().unwrap();
                            if el > sl.0 {
                                *sl = (el, p.display().to_string());
                            }
                        }
                        if !lines.is_empty() || !elines.is_empty() {
                            outputs.lock().unwrap().push((i, lines, elines));
                        }
                    });
                }
            });

            let mut out = outputs.into_inner().unwrap();
            out.sort_by_key(|(i, _, _)| *i);
            for (_, lines, elines) in out {
                for l in lines {
                    println!("{l}");
                }
                for l in elines {
                    eprintln!("{l}");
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
            let errors = total_errors.load(Ordering::Relaxed);
            if errors > 0 {
                eprintln!("Total errors: {errors}");
            }
            if url_db.is_some() {
                eprintln!("Files with listed URLs: {} (URL policy {})", total_listed.load(Ordering::Relaxed), url_policy.name());
                if url_heuristics != scour::url::extract::Policy::Off {
                    eprintln!("Files with suspicious URLs: {} (URL heuristics {})", total_suspicious.load(Ordering::Relaxed), url_heuristics.name());
                }
            }
            if file_heuristics != scour::url::extract::Policy::Off {
                eprintln!("Files with suspicious behaviour: {} (file heuristics {}, score >= {})", total_heur.load(Ordering::Relaxed), file_heuristics.name(), scour::heur::THRESHOLD);
            }
            if sim_db.is_some() {
                eprintln!("Files with similarity matches: {} (similarity policy {})", total_similar.load(Ordering::Relaxed), sim_opts.policy.name());
            }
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
            if errors > 0 {
                std::process::exit(2);
            }
        }
        "serve" => {
            let fcfg = match args.take("--config") {
                Some(p) => config::load_config(&PathBuf::from(p))?,
                None => config::FileConfig::default(),
            };
            let db_path = args.take("--db").map(PathBuf::from).or(fcfg.db_path).context("missing --db FILE (or db in scour.toml)")?;
            let url_db_path = args.take("--url-db").map(PathBuf::from).or(fcfg.url_db_path);
            let url_policy = args.take("--url-policy").map(|v| scour::url::extract::Policy::parse(&v)).transpose()?.or(fcfg.url_policy).unwrap_or_default();
            let url_heuristics = args.take("--url-heuristics").map(|v| scour::url::extract::Policy::parse(&v)).transpose()?.or(fcfg.url_heuristics).unwrap_or_default();
            let file_heuristics = args.take("--file-heuristics").map(|v| scour::heur::parse_policy(&v)).transpose()?.or(fcfg.file_heuristics).unwrap_or_default();
            let sim_db_path = args.take("--sim-db").map(PathBuf::from).or(fcfg.sim_db_path);
            let sim = scour::sim::MatchOptions {
                policy: args.take("--sim-policy").map(|v| scour::sim::parse_policy(&v)).transpose()?.or(fcfg.sim_policy).unwrap_or_default(),
                tlsh_max: args.take("--sim-tlsh-max").map(|v| scour::sim::parse_tlsh_max(&v)).transpose()?.or(fcfg.sim_tlsh_max),
                ssdeep_min: args.take("--sim-ssdeep-min").map(|v| scour::sim::parse_ssdeep_min(&v)).transpose()?.or(fcfg.sim_ssdeep_min),
                budget: args.take("--sim-budget").map(|v| scour::sim::parse_budget(&v)).transpose()?.or(fcfg.sim_budget).unwrap_or(scour::sim::DEFAULT_BUDGET),
            };
            let ml_db_path = args.take("--ml-db").map(PathBuf::from).or(fcfg.ml_db_path);
            let ml_policy = args.take("--ml-policy").map(|v| scour::ml::parse_policy(&v)).transpose()?.or(fcfg.ml_policy).unwrap_or_default();
            let http = args.take("--http").or(fcfg.http_addr);
            let http_socket = args.take("--http-socket").map(PathBuf::from).or(fcfg.http_socket);
            let socket_mode = match args.take("--socket-mode") {
                Some(v) => Some(u32::from_str_radix(v.trim_start_matches("0o"), 8).context("bad --socket-mode")?),
                None => fcfg.socket_mode,
            };
            let http_api_key = args.take("--api-key").or(fcfg.http_api_key);
            let clamd_socket = args.take("--clamd-socket").map(PathBuf::from).or(fcfg.clamd_socket);
            let clamd_tcp = args.take("--clamd-tcp").or(fcfg.clamd_tcp);
            let icap_tcp = args.take("--icap-tcp").or(fcfg.icap_tcp);
            let audit = scour::audit::AuditConfig {
                jsonl_path: args.take("--audit-log").map(PathBuf::from).or(fcfg.audit_log),
                webhook_url: args.take("--webhook-url").or(fcfg.webhook_url),
                syslog_addr: args.take("--syslog-addr").or(fcfg.syslog_addr),
            };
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
            let delta_cache = args.has("--delta-cache") || fcfg.delta_cache.unwrap_or(false);
            let mut limits = fcfg.limits;
            args.apply_limits(&mut limits)?;
            limits.file_heuristics = file_heuristics;
            let spill_max = args.take("--spill-max").map(|v| config::parse_size(&v)).transpose()?
                .or(fcfg.spill_max).unwrap_or_else(|| stream_max.max(limits.max_file_size).saturating_mul(threads.max(1) as u64));
            if !args.0.is_empty() {
                bail!("unexpected arguments: {:?}", args.0);
            }
            server::serve(server::Config {
                db_path,
                url_db_path,
                url_policy,
                url_heuristics,
                sim_db_path,
                sim,
                ml_db_path,
                ml_policy,
                http,
                http_socket,
                socket_mode,
                http_api_key,
                clamd_socket,
                clamd_tcp,
                icap_tcp,
                audit,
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
                delta_cache,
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
                let list = |s: String| -> Vec<String> { s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect() };
                let feeds_arg = args.take("--feeds");
                let feeds_dir = args.take("--feeds-dir").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("./feeds"));
                let out_db = args.take("-o").map(PathBuf::from);
                let ml_out = args.take("--ml-out").map(PathBuf::from);
                let url_only = args.has("--url-only");
                let url_db = args.take("--url-db").map(PathBuf::from);
                let url_feeds = args.take("--url-feeds").map(list);
                let url_allow: Vec<PathBuf> = args.take_all("--url-allow").into_iter().map(PathBuf::from).collect();
                let url_mirrors = args
                    .take_all("--url-mirror")
                    .into_iter()
                    .map(|m| m.split_once('=').map(|(n, u)| (n.to_string(), u.to_string())).with_context(|| format!("--url-mirror {m:?}: expected LIST=URL")))
                    .collect::<Result<Vec<_>>>()?;
                let url_reload_url = args.take("--url-reload-url");
                let url_popular_top = args.take("--url-popular-top");
                let url_stale_days = args.take("--url-stale-days");
                let phishtank_key = args.take("--phishtank-key");
                let phishtank_user = args.take("--phishtank-user");
                let sim_only = args.has("--sim-only");
                let sim_db = args.take("--sim-db").map(PathBuf::from);
                let sim_inputs = args.take_all("--sim-input");
                let sim_excludes: Vec<PathBuf> = args.take_all("--sim-exclude").into_iter().map(PathBuf::from).collect();
                let sim_no_default_exclude = args.has("--sim-no-default-exclude");
                let sim_force = args.has("--sim-force");
                let clamav_dir = args.take("--clamav-dir").map(PathBuf::from);
                let clamav_mirror = args.take("--clamav-mirror");
                let run_freshclam = !args.has("--no-freshclam");
                let abusech_key = args.take("--abusech-key");
                let mut extra_inputs: Vec<PathBuf> = args.take_all("--extra").into_iter().map(PathBuf::from).collect();
                extra_inputs.extend(args.take_all("--ign2").into_iter().map(PathBuf::from));
                let ignore_sigs = args.take_all("--ignore-sig");
                let include_pua = args.has("--include-pua");
                let include_indicators = args.has("--include-indicators");
                let delta = args.has("--delta");
                let reload_url = args.take("--reload-url");
                let api_key = args.take("--api-key");
                if !args.0.is_empty() {
                    bail!("unexpected arguments: {:?}", args.0);
                }
                if url_only && sim_only {
                    bail!("--url-only and --sim-only cannot be combined; pass both --url-db and --sim-db without *-only, or run separately");
                }
                let url = match url_db {
                    Some(out_db) => Some(scour::update::UrlUpdateOptions {
                        feeds: url_feeds.unwrap_or_else(scour::update::default_url_feed_ids),
                        out_db,
                        allow_files: url_allow,
                        mirrors: url_mirrors,
                        phishtank_key,
                        phishtank_user,
                        reload_url: url_reload_url,
                        popular_top: num_value(
                            "--url-popular-top",
                            url_popular_top,
                            scour::url::build::POPULAR_DEFAULT_TOP as u64,
                            scour::url::build::POPULAR_MAX_TOP as u64,
                        )? as usize,
                        stale_days: num_value("--url-stale-days", url_stale_days, scour::update::DEFAULT_STALE_DAYS, 3650)?,
                    }),
                    None => {
                        let url_opts = [
                            ("--url-only", url_only),
                            ("--url-feeds", url_feeds.is_some()),
                            ("--url-allow", !url_allow.is_empty()),
                            ("--url-mirror", !url_mirrors.is_empty()),
                            ("--url-reload-url", url_reload_url.is_some()),
                            ("--url-popular-top", url_popular_top.is_some()),
                            ("--url-stale-days", url_stale_days.is_some()),
                            ("--phishtank-key", phishtank_key.is_some()),
                            ("--phishtank-user", phishtank_user.is_some()),
                        ];
                        if let Some((flag, _)) = url_opts.iter().find(|(_, given)| *given) {
                            bail!("{flag} needs --url-db FILE.scurl");
                        }
                        None
                    }
                };
                let sim = match sim_db {
                    Some(out_db) => Some(scour::update::SimUpdateOptions {
                        out_db,
                        inputs: sim_inputs,
                        exclude_files: sim_excludes,
                        default_exclude: !sim_no_default_exclude,
                        min_interval: scour::update::SIM_DEFAULT_INTERVAL,
                        force: sim_force,
                    }),
                    None => {
                        let sim_opts = [
                            ("--sim-only", sim_only),
                            ("--sim-input", !sim_inputs.is_empty()),
                            ("--sim-exclude", !sim_excludes.is_empty()),
                            ("--sim-no-default-exclude", sim_no_default_exclude),
                            ("--sim-force", sim_force),
                        ];
                        if let Some((flag, _)) = sim_opts.iter().find(|(_, given)| *given) {
                            bail!("{flag} needs --sim-db FILE.scsim");
                        }
                        None
                    }
                };
                if url_only && sim.is_some() {
                    bail!("--sim-db cannot be combined with --url-only");
                }
                if sim_only && url.is_some() {
                    bail!("--url-db cannot be combined with --sim-only");
                }
                let feeds = if url_only || sim_only {
                    let mode = if url_only { "--url-only updates only the URL feeds and --url-db" } else { "--sim-only updates only the similarity database (--sim-db)" };
                    let sig_opts = [
                        ("--feeds", feeds_arg.is_some()),
                        ("-o", out_db.is_some()),
                        ("--reload-url", reload_url.is_some()),
                        ("--clamav-dir", clamav_dir.is_some()),
                        ("--clamav-mirror", clamav_mirror.is_some()),
                        ("--extra/--ign2", !extra_inputs.is_empty()),
                        ("--ignore-sig", !ignore_sigs.is_empty()),
                        ("--include-pua", include_pua),
                        ("--include-indicators", include_indicators),
                    ];
                    if let Some((flag, _)) = sig_opts.iter().find(|(_, given)| *given) {
                        bail!("{flag} is a signature option; {mode}");
                    }
                    Vec::new()
                } else {
                    feeds_arg.map(list).unwrap_or_else(scour::update::default_feed_ids)
                };
                let rep = scour::update::run_update(&scour::update::UpdateOptions {
                    feeds,
                    feeds_dir,
                    out_db,
                    ml_out,
                    clamav_dir,
                    clamav_mirror,
                    run_freshclam,
                    extra_inputs,
                    include_pua,
                    include_indicators,
                    ignore_sigs,
                    delta,
                    abusech_key,
                    reload_url,
                    api_key,
                    url,
                    sim,
                })?;
                if !url_only && !sim_only {
                    eprintln!(
                        "scour update: finished {} feed(s) in {:.1}s (compiled={}, reloaded={})",
                        rep.feeds.len(),
                        rep.elapsed_ms as f64 / 1000.0,
                        rep.compiled_db.is_some(),
                        rep.reloaded
                    );
                }
                if let Some(u) = &rep.url {
                    eprintln!(
                        "scour update: finished {} URL list(s) in {:.1}s (url_compiled={}, url_reloaded={})",
                        u.lists.len(),
                        rep.elapsed_ms as f64 / 1000.0,
                        u.compiled,
                        u.reloaded
                    );
                }
                if let Some(s) = &rep.sim {
                    eprintln!(
                        "scour update: similarity database ({}) in {:.1}s (sim_compiled={}, samples={}, imp={}, tlsh={}, ssdeep={})",
                        s.status,
                        rep.elapsed_ms as f64 / 1000.0,
                        s.compiled,
                        s.samples,
                        s.imp,
                        s.tlsh,
                        s.ssdeep
                    );
                }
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
                let ml_db_path = args.take("--ml-db").map(PathBuf::from);
                let ml_enabled = !args.has("--no-ml");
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
                let desktop_notifications = !args.has("--no-notifications");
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
                    ml_db_path,
                    ml_enabled,
                    watch_paths,
                    excludes,
                    quarantine_dir,
                    feeds_dir,
                    feeds,
                    clamav_dir,
                    auto_quarantine,
                    policy_strict,
                    desktop_notifications,
                })?;
            }
        }
        "-h" | "--help" | "help" => print!("{USAGE}"),
        other => bail!("unknown command {other:?}\n\n{USAGE}"),
    }
    Ok(())
}
