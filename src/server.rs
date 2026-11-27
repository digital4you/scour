//! clamd-compatible socket protocol: PING, VERSION, RELOAD, SHUTDOWN, STATS,
//! INSTREAM, SCAN, CONTSCAN, MULTISCAN, ALLMATCHSCAN, IDSESSION/END.
//! Commands may be prefixed with `z` (NUL-terminated) or `n` (newline-terminated).

use crate::db::Db;
use crate::engine::{Limits, Scanner};
use anyhow::{Context, Result};
use memmap2::Mmap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

pub struct Config {
    pub db_path: PathBuf,
    pub unix_socket: Option<PathBuf>,
    pub tcp: Option<String>,
    pub threads: usize,
    pub limits: Limits,
    pub stream_max: u64,
    pub tmpdir: PathBuf,
    pub check_interval: Duration,
    pub read_timeout: Duration,
}

struct Shared {
    cfg: Config,
    db: RwLock<Arc<Db>>,
    shutdown: AtomicBool,
    scans: AtomicU64,
    found: AtomicU64,
    started: Instant,
}

trait Stream: Read + Write + Send {}
impl<T: Read + Write + Send> Stream for T {}

fn log(msg: &str) {
    eprintln!("clamlite: {msg}");
}

fn db_version(db: &Db) -> (String, String) {
    // prefer the daily database's version for the VERSION reply
    let mut best = ("0".to_string(), String::new());
    for line in db.meta().lines() {
        let f: Vec<&str> = line.splitn(3, ':').collect();
        if f.len() == 3 && (f[0] == "daily" || best.0 == "0") {
            best = (f[1].to_string(), f[2].to_string());
        }
    }
    best
}

impl Shared {
    fn current(&self) -> Arc<Db> {
        self.db.read().unwrap().clone()
    }

    fn reload(&self, force: bool) -> Result<bool> {
        use std::os::unix::fs::MetadataExt;
        let md = std::fs::metadata(&self.cfg.db_path)?;
        let id = (md.dev(), md.ino(), md.mtime());
        if !force && self.current().file_id == id {
            return Ok(false);
        }
        let t = Instant::now();
        let new = Arc::new(Db::open(&self.cfg.db_path)?);
        let (v, _) = db_version(&new);
        *self.db.write().unwrap() = new;
        log(&format!("database reloaded (version {v}) in {:?}", t.elapsed()));
        Ok(true)
    }
}

/// Scan input: either a small in-memory buffer or a memory-mapped file.
enum Data {
    Mem(Vec<u8>),
    Map(Mmap),
}

impl std::ops::Deref for Data {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Data::Mem(v) => v,
            Data::Map(m) => m,
        }
    }
}

fn map_file(path: &Path) -> Result<Data> {
    let f = std::fs::File::open(path)?;
    if f.metadata()?.len() == 0 {
        return Ok(Data::Mem(Vec::new()));
    }
    // SAFETY: read-only mapping; a concurrent truncation could fault, as with clamd's own mmap use.
    Ok(Data::Map(unsafe { Mmap::map(&f)? }))
}

/// Streams larger than this are spilled to an unlinked temp file and mapped,
/// so a big upload does not sit in anonymous memory.
const SPILL_AT: usize = 4 << 20;

fn read_instream(r: &mut impl Read, sh: &Shared) -> Result<Option<Data>> {
    let mut mem: Vec<u8> = Vec::new();
    let mut file: Option<std::fs::File> = None;
    let mut total: u64 = 0;
    let mut chunk = vec![0u8; 64 << 10];
    loop {
        let mut lb = [0u8; 4];
        r.read_exact(&mut lb).context("reading chunk length")?;
        let mut len = u32::from_be_bytes(lb) as usize;
        if len == 0 {
            break;
        }
        total += len as u64;
        if total > sh.cfg.stream_max {
            return Ok(None);
        }
        while len > 0 {
            let n = len.min(chunk.len());
            r.read_exact(&mut chunk[..n]).context("reading chunk")?;
            match &mut file {
                Some(f) => f.write_all(&chunk[..n])?,
                None => {
                    mem.extend_from_slice(&chunk[..n]);
                    if mem.len() > SPILL_AT {
                        let mut f = tempfile(&sh.cfg.tmpdir)?;
                        f.write_all(&mem)?;
                        mem = Vec::new();
                        file = Some(f);
                    }
                }
            }
            len -= n;
        }
    }
    match file {
        // SAFETY: the temp file is unlinked and private to this request.
        Some(f) => Ok(Some(Data::Map(unsafe { Mmap::map(&f)? }))),
        None => Ok(Some(Data::Mem(mem))),
    }
}

fn tempfile(dir: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    static N: AtomicU64 = AtomicU64::new(0);
    for _ in 0..100 {
        let p = dir.join(format!("clamlite-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        match std::fs::OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(&p) {
            Ok(f) => {
                let _ = std::fs::remove_file(&p);
                return Ok(f);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| format!("creating temp file in {}", dir.display())),
        }
    }
    anyhow::bail!("could not create temp file")
}

fn scan_data(sh: &Shared, data: &[u8]) -> Option<String> {
    let db = sh.current();
    let r = Scanner::new(&db, &sh.cfg.limits).scan(data);
    sh.scans.fetch_add(1, Ordering::Relaxed);
    if r.is_some() {
        sh.found.fetch_add(1, Ordering::Relaxed);
    }
    r
}

/// Scan a path (file or directory tree). Returns reply lines.
fn scan_path(sh: &Shared, path: &Path, all: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![path.to_path_buf()];
    while let Some(p) = stack.pop() {
        let md = match std::fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(e) => {
                out.push(format!("{}: {} ERROR", p.display(), e));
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
                Err(e) => out.push(format!("{}: {} ERROR", p.display(), e)),
            }
            continue;
        }
        if !md.is_file() {
            continue;
        }
        match map_file(&p) {
            Ok(d) => {
                if let Some(name) = scan_data(sh, &d) {
                    out.push(format!("{}: {} FOUND", p.display(), name));
                    if !all {
                        return out;
                    }
                }
            }
            Err(e) => out.push(format!("{}: {} ERROR", p.display(), e)),
        }
    }
    if out.is_empty() {
        out.push(format!("{}: OK", path.display()));
    }
    out
}

/// Read one command. Returns (command, terminator) or None at EOF.
fn read_command(r: &mut BufReader<Box<dyn Stream>>) -> Result<Option<(String, u8)>> {
    let mut first = [0u8; 1];
    if r.read(&mut first)? == 0 {
        return Ok(None);
    }
    let (delim, mut buf) = match first[0] {
        b'z' => (0u8, Vec::new()),
        b'n' => (b'\n', Vec::new()),
        c => (b'\n', vec![c]),
    };
    let mut rest = Vec::new();
    r.take(1024).read_until(delim, &mut rest)?;
    if rest.last() == Some(&delim) {
        rest.pop();
    }
    buf.extend_from_slice(&rest);
    let cmd = String::from_utf8_lossy(&buf).trim_end_matches(['\r', '\n']).to_string();
    Ok(Some((cmd, delim)))
}

fn handle(stream: Box<dyn Stream>, sh: &Shared) -> Result<()> {
    let mut r = BufReader::with_capacity(64 << 10, stream);
    let mut session = false;
    let mut req_id = 0u64;
    loop {
        let Some((cmd, delim)) = read_command(&mut r)? else { return Ok(()) };
        req_id += 1;
        let (verb, arg) = match cmd.split_once(' ') {
            Some((v, a)) => (v.to_string(), a.to_string()),
            None => (cmd.clone(), String::new()),
        };
        let mut replies: Vec<String> = Vec::new();
        let mut close = !session;
        match verb.as_str() {
            "PING" => replies.push("PONG".into()),
            "VERSION" => {
                let (v, d) = db_version(&sh.current());
                replies.push(format!("clamlite {}/{}/{}", env!("CARGO_PKG_VERSION"), v, d));
            }
            "VERSIONCOMMANDS" => {
                let (v, d) = db_version(&sh.current());
                replies.push(format!(
                    "clamlite {}/{}/{}| COMMANDS: SCAN CONTSCAN MULTISCAN ALLMATCHSCAN INSTREAM PING VERSION RELOAD SHUTDOWN STATS IDSESSION END",
                    env!("CARGO_PKG_VERSION"),
                    v,
                    d
                ));
            }
            "RELOAD" => {
                match sh.reload(true) {
                    Ok(_) => replies.push("RELOADING".into()),
                    Err(e) => replies.push(format!("RELOAD failed: {e} ERROR")),
                }
            }
            "SHUTDOWN" => {
                sh.shutdown.store(true, Ordering::SeqCst);
                if let Some(p) = &sh.cfg.unix_socket {
                    let _ = std::fs::remove_file(p);
                }
                log("shutdown requested");
                std::process::exit(0);
            }
            "STATS" => {
                replies.push(format!(
                    "POOLS: 1\n\nSTATE: VALID PRIMARY\nTHREADS: max {}\nUPTIME: {}s\nSCANS: {}\nFOUND: {}\nMEMSTATS: {}\nEND",
                    sh.cfg.threads,
                    sh.started.elapsed().as_secs(),
                    sh.scans.load(Ordering::Relaxed),
                    sh.found.load(Ordering::Relaxed),
                    crate::memstats()
                ));
            }
            "IDSESSION" => {
                session = true;
                close = false;
                req_id = 0;
            }
            "END" => return Ok(()),
            "INSTREAM" => match read_instream(&mut r, sh)? {
                None => {
                    replies.push("INSTREAM size limit exceeded. ERROR".into());
                    close = true;
                }
                Some(d) => match scan_data(sh, &d) {
                    Some(name) => replies.push(format!("stream: {name} FOUND")),
                    None => replies.push("stream: OK".into()),
                },
            },
            "SCAN" | "CONTSCAN" | "MULTISCAN" | "ALLMATCHSCAN" if !arg.is_empty() => {
                replies = scan_path(sh, Path::new(&arg), verb != "SCAN");
            }
            _ => {
                replies.push("UNKNOWN COMMAND".into());
                close = true;
            }
        }
        let w = r.get_mut();
        for line in replies {
            if session {
                write!(w, "{req_id}: ")?;
            }
            w.write_all(line.as_bytes())?;
            w.write_all(&[delim])?;
        }
        w.flush()?;
        if close {
            return Ok(());
        }
    }
}

pub fn serve(cfg: Config) -> Result<()> {
    let db = Arc::new(Db::open(&cfg.db_path)?);
    let (v, d) = db_version(&db);
    log(&format!("database {} loaded (version {v}, {d})", cfg.db_path.display()));
    let threads = cfg.threads.max(1);
    let sh = Arc::new(Shared { cfg, db: RwLock::new(db), shutdown: AtomicBool::new(false), scans: AtomicU64::new(0), found: AtomicU64::new(0), started: Instant::now() });

    let (tx, rx) = mpsc::sync_channel::<Box<dyn Stream>>(threads * 4);
    let rx = Arc::new(Mutex::new(rx));
    for _ in 0..threads {
        let rx = rx.clone();
        let sh = sh.clone();
        std::thread::spawn(move || loop {
            let s = match rx.lock().unwrap().recv() {
                Ok(s) => s,
                Err(_) => return,
            };
            if let Err(e) = handle(s, &sh) {
                log(&format!("connection error: {e:#}"));
            }
        });
    }

    // database watcher: picks up a recompiled file without restarting
    {
        let sh = sh.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(sh.cfg.check_interval);
            if let Err(e) = sh.reload(false) {
                log(&format!("database check failed: {e:#}"));
            }
        });
    }

    let mut handles = Vec::new();
    let timeout = sh.cfg.read_timeout;
    if let Some(p) = sh.cfg.unix_socket.clone() {
        if p.exists() {
            if std::os::unix::net::UnixStream::connect(&p).is_ok() {
                anyhow::bail!("{} is in use by another server", p.display());
            }
            std::fs::remove_file(&p)?;
        }
        let l = UnixListener::bind(&p).with_context(|| format!("binding {}", p.display()))?;
        log(&format!("listening on {}", p.display()));
        let tx = tx.clone();
        handles.push(std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let _ = s.set_read_timeout(Some(timeout));
                if tx.send(Box::new(s)).is_err() {
                    return;
                }
            }
        }));
    }
    if let Some(addr) = sh.cfg.tcp.clone() {
        let l = TcpListener::bind(&addr).with_context(|| format!("binding {addr}"))?;
        log(&format!("listening on tcp {addr}"));
        let tx = tx.clone();
        handles.push(std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let _ = s.set_read_timeout(Some(timeout));
                let _ = s.set_nodelay(true);
                if tx.send(Box::new(s)).is_err() {
                    return;
                }
            }
        }));
    }
    if handles.is_empty() {
        anyhow::bail!("no listener configured (use --socket and/or --tcp)");
    }
    drop(tx);
    for h in handles {
        let _ = h.join();
    }
    Ok(())
}
