//! clamd-compatible socket protocol: PING, VERSION, VERSIONCOMMANDS, RELOAD,
//! SHUTDOWN, STATS, INSTREAM, FILDES, SCAN, CONTSCAN, MULTISCAN, ALLMATCHSCAN,
//! IDSESSION/END.
//!
//! Safety improvements over clamd:
//! - Safe file reading (O_NOFOLLOW | O_NONBLOCK + fstat S_ISREG + private spill
//!   copy instead of mmapping untrusted external files): immune to SIGBUS truncation
//!   crashes and FIFO/symlink TOCTOU attacks.
//! - Content-addressed BLAKE3 result cache (cryptographically collision-resistant).
//! - Read AND write socket timeouts, command line length limits, graceful
//!   SIGTERM/SIGINT/SIGHUP handling, and Linux PR_SET_NO_NEW_PRIVS hardening.

use crate::cache::{CachedResult, ResultCache};
use crate::db::Db;
use crate::engine::{Limits, Scanner};
use crate::sandbox::{self, SandboxMode};
use anyhow::{bail, Context, Result};
use memmap2::Mmap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

const MAX_CMD_LEN: usize = 4096;
const SPILL_AT: usize = 4 << 20;
const MAX_DIR_DEPTH: usize = 64;

static SIG_SHUTDOWN: AtomicBool = AtomicBool::new(false);
static SIG_RELOAD: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_term(_sig: libc::c_int) {
    SIG_SHUTDOWN.store(true, Ordering::SeqCst);
}

extern "C" fn handle_hup(_sig: libc::c_int) {
    SIG_RELOAD.store(true, Ordering::SeqCst);
}

fn install_signals_and_harden() {
    unsafe {
        libc::signal(libc::SIGTERM, handle_term as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, handle_term as *const () as libc::sighandler_t);
        libc::signal(libc::SIGHUP, handle_hup as *const () as libc::sighandler_t);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        // Prevent privilege escalation via execve/setuid (no-op if unsupported)
        #[cfg(target_os = "linux")]
        {
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        }
    }
}

pub struct Config {
    pub db_path: PathBuf,
    pub unix_socket: Option<PathBuf>,
    pub socket_mode: Option<u32>,
    pub tcp: Option<String>,
    pub http: Option<String>,
    pub http_api_key: Option<String>,
    pub sandbox: SandboxMode,
    pub threads: usize,
    pub limits: Limits,
    pub stream_max: u64,
    pub tmpdir: PathBuf,
    pub check_interval: Duration,
    pub read_timeout: Duration,
    pub cache_size: usize,
}

pub(crate) struct Shared {
    pub cfg: Config,
    pub db: RwLock<(u64, Arc<Db>)>,
    pub cache: ResultCache,
    pub shutdown: AtomicBool,
    pub scans: AtomicU64,
    pub found: AtomicU64,
    pub started: Instant,
    pub sandbox_status: String,
}

enum ClientStream {
    Unix(UnixStream),
    Tcp(TcpStream),
    Http(TcpStream),
}

impl Read for ClientStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            ClientStream::Unix(s) => s.read(buf),
            ClientStream::Tcp(s) | ClientStream::Http(s) => s.read(buf),
        }
    }
}

impl Write for ClientStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            ClientStream::Unix(s) => s.write(buf),
            ClientStream::Tcp(s) | ClientStream::Http(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            ClientStream::Unix(s) => s.flush(),
            ClientStream::Tcp(s) | ClientStream::Http(s) => s.flush(),
        }
    }
}

impl ClientStream {
    fn unix_fd(&self) -> Option<RawFd> {
        match self {
            ClientStream::Unix(s) => Some(s.as_raw_fd()),
            ClientStream::Tcp(_) | ClientStream::Http(_) => None,
        }
    }
}

fn log(msg: &str) {
    eprintln!("clamlite: {msg}");
}

pub(crate) fn db_version(db: &Db) -> (String, String) {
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
    pub(crate) fn current(&self) -> (u64, Arc<Db>) {
        self.db.read().unwrap().clone()
    }

    pub(crate) fn reload(&self, force: bool) -> Result<bool> {
        use std::os::unix::fs::MetadataExt;
        let md = std::fs::metadata(&self.cfg.db_path)?;
        let id = (md.dev(), md.ino(), md.mtime());
        if !force && self.current().1.file_id == id {
            return Ok(false);
        }
        let t = Instant::now();
        let new = Arc::new(Db::open(&self.cfg.db_path)?);
        let (v, _) = db_version(&new);
        {
            let mut g = self.db.write().unwrap();
            let next_gen = g.0 + 1;
            *g = (next_gen, new);
        }
        self.cache.clear();
        log(&format!("database reloaded (version {v}) in {:?}", t.elapsed()));
        Ok(true)
    }
}

/// Scan input: either an in-memory buffer or a memory-mapped private unlinked temp file.
/// Never mmaps external user files directly, eliminating SIGBUS crashes on concurrent truncation.
pub enum Data {
    Mem(Vec<u8>),
    Map(Mmap),
    TooLarge,
}

impl Data {
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Data::Mem(v) => v,
            Data::Map(m) => m,
            Data::TooLarge => &[],
        }
    }
}

/// Safely open and read an external file without TOCTOU or SIGBUS hazards:
/// - Opens with `O_NOFOLLOW | O_NONBLOCK` so symlinks aren't followed and FIFOs cannot block.
/// - Verifies `fstat` is a regular file.
/// - Copies into RAM (<= 4 MiB) or a private unlinked temp file (> 4 MiB), bounded by `max_file_size`.
pub fn read_file_safe(path: &Path, max_file_size: u64, tmpdir: &Path) -> Result<Data> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    read_open_file_safe(f, max_file_size, tmpdir)
}

fn read_open_file_safe(mut f: File, max_file_size: u64, tmpdir: &Path) -> Result<Data> {
    let md = f.metadata()?;
    if !md.file_type().is_file() {
        bail!("not a regular file");
    }
    let len = md.len();
    if len == 0 {
        return Ok(Data::Mem(Vec::new()));
    }
    if len > max_file_size {
        return Ok(Data::TooLarge);
    }
    let _ = f.seek(SeekFrom::Start(0));
    if len as usize <= SPILL_AT {
        let mut buf = Vec::with_capacity(len as usize);
        let n = (&mut f).take(max_file_size.saturating_add(1)).read_to_end(&mut buf)?;
        if n as u64 > max_file_size {
            return Ok(Data::TooLarge);
        }
        Ok(Data::Mem(buf))
    } else {
        let mut tf = tempfile(tmpdir)?;
        let mut total = 0u64;
        let mut chunk = [0u8; 64 << 10];
        loop {
            let n = f.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > max_file_size {
                return Ok(Data::TooLarge);
            }
            tf.write_all(&chunk[..n])?;
        }
        if total == 0 {
            return Ok(Data::Mem(Vec::new()));
        }
        // SAFETY: `tf` is unlinked and private to this request; cannot be truncated externally.
        Ok(Data::Map(unsafe { Mmap::map(&tf)? }))
    }
}

/// Receive one file descriptor over a Unix domain socket via `SCM_RIGHTS` (`FILDES`).
fn recv_fd(sock: RawFd) -> Result<OwnedFd> {
    let mut dummy = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: dummy.as_mut_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    let mut cmsg_buf = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_buf.len() as _;

    let n = unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if n < 0 {
        return Err(std::io::Error::last_os_error()).context("recvmsg FILDES");
    }
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let mut fd: RawFd = -1;
                std::ptr::copy_nonoverlapping(libc::CMSG_DATA(cmsg), &mut fd as *mut RawFd as *mut u8, std::mem::size_of::<RawFd>());
                if fd >= 0 {
                    return Ok(OwnedFd::from_raw_fd(fd));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    bail!("no file descriptor passed with FILDES")
}

fn read_instream(r: &mut impl Read, sh: &Shared) -> Result<Option<Data>> {
    let mut mem: Vec<u8> = Vec::new();
    let mut file: Option<File> = None;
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
        Some(f) => Ok(Some(Data::Map(unsafe { Mmap::map(&f)? }))),
        None => Ok(Some(Data::Mem(mem))),
    }
}

pub fn tempfile(dir: &Path) -> Result<File> {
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
    bail!("could not create temp file")
}

pub(crate) fn scan_slice_detailed(sh: &Shared, slice: &[u8], allmatch: bool) -> (Vec<String>, String, bool) {
    let (db_gen, db) = sh.current();
    let h = ResultCache::hash_data(slice);
    let hex_hash = crate::cvd::hex(&h);
    if sh.cache.is_enabled() {
        if let Some(hit) = sh.cache.get(db_gen, allmatch, slice.len() as u64, h) {
            sh.scans.fetch_add(1, Ordering::Relaxed);
            let v = match hit {
                CachedResult::Clean => Vec::new(),
                CachedResult::Infected(v) => {
                    sh.found.fetch_add(1, Ordering::Relaxed);
                    v
                }
            };
            return (v, hex_hash, true);
        }
    }
    let mut scanner = Scanner::new(&db, &sh.cfg.limits);
    let matches = if allmatch {
        scanner.scan_all(slice)
    } else {
        scanner.scan(slice).into_iter().collect()
    };
    sh.scans.fetch_add(1, Ordering::Relaxed);
    if !matches.is_empty() {
        sh.found.fetch_add(1, Ordering::Relaxed);
    }
    if sh.cache.is_enabled() {
        let cv = if matches.is_empty() {
            CachedResult::Clean
        } else {
            CachedResult::Infected(matches.clone())
        };
        sh.cache.insert(db_gen, allmatch, slice.len() as u64, h, cv);
    }
    (matches, hex_hash, false)
}

fn scan_data_impl(sh: &Shared, data: &Data, allmatch: bool) -> Vec<String> {
    if matches!(data, Data::TooLarge) {
        sh.scans.fetch_add(1, Ordering::Relaxed);
        if sh.cfg.limits.alert_exceeds_max {
            sh.found.fetch_add(1, Ordering::Relaxed);
            return vec!["Heuristics.Limits.Exceeded.MaxFileSize".to_string()];
        }
        return Vec::new();
    }
    scan_slice_detailed(sh, data.as_slice(), allmatch).0
}

fn collect_files(path: &Path) -> (Vec<PathBuf>, Vec<String>) {
    let mut files = Vec::new();
    let mut errs = Vec::new();
    let mut stack = vec![(path.to_path_buf(), 0usize)];
    while let Some((p, depth)) = stack.pop() {
        let md = match std::fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(e) => {
                errs.push(format!("{}: {} ERROR", p.display(), e));
                continue;
            }
        };
        if md.is_dir() {
            if depth >= MAX_DIR_DEPTH {
                continue;
            }
            match std::fs::read_dir(&p) {
                Ok(rd) => {
                    let mut v: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
                    v.sort_by(|a, b| b.cmp(a));
                    for child in v {
                        stack.push((child, depth + 1));
                    }
                }
                Err(e) => errs.push(format!("{}: {} ERROR", p.display(), e)),
            }
            continue;
        }
        if md.is_file() {
            files.push(p);
        }
    }
    (files, errs)
}

/// Scan a path (file or directory tree). Supports SCAN, CONTSCAN, ALLMATCHSCAN, and parallel MULTISCAN.
fn scan_path(sh: &Shared, path: &Path, verb: &str) -> Vec<String> {
    let cont = verb != "SCAN";
    let allmatch = verb == "ALLMATCHSCAN";
    let parallel = verb == "MULTISCAN";

    if parallel {
        let (files, mut out) = collect_files(path);
        if files.len() > 1 && sh.cfg.threads > 1 {
            let workers = sh.cfg.threads.min(files.len());
            let idx = AtomicU64::new(0);
            let results: Mutex<Vec<(usize, Vec<String>)>> = Mutex::new(Vec::new());
            std::thread::scope(|scope| {
                for _ in 0..workers {
                    scope.spawn(|| loop {
                        let i = idx.fetch_add(1, Ordering::Relaxed) as usize;
                        if i >= files.len() {
                            break;
                        }
                        let p = &files[i];
                        let mut lines = Vec::new();
                        match read_file_safe(p, sh.cfg.limits.max_file_size, &sh.cfg.tmpdir) {
                            Ok(d) => {
                                for name in scan_data_impl(sh, &d, false) {
                                    lines.push(format!("{}: {} FOUND", p.display(), name));
                                }
                            }
                            Err(e) => lines.push(format!("{}: {} ERROR", p.display(), e)),
                        }
                        if !lines.is_empty() {
                            results.lock().unwrap().push((i, lines));
                        }
                    });
                }
            });
            let mut res = results.into_inner().unwrap();
            res.sort_by_key(|(i, _)| *i);
            for (_, lines) in res {
                out.extend(lines);
            }
            if out.is_empty() {
                out.push(format!("{}: OK", path.display()));
            }
            return out;
        }
    }

    let mut out = Vec::new();
    let mut stack = vec![(path.to_path_buf(), 0usize)];
    while let Some((p, depth)) = stack.pop() {
        let md = match std::fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(e) => {
                out.push(format!("{}: {} ERROR", p.display(), e));
                continue;
            }
        };
        if md.is_dir() {
            if depth >= MAX_DIR_DEPTH {
                continue;
            }
            match std::fs::read_dir(&p) {
                Ok(rd) => {
                    let mut v: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
                    v.sort_by(|a, b| b.cmp(a));
                    for child in v {
                        stack.push((child, depth + 1));
                    }
                }
                Err(e) => out.push(format!("{}: {} ERROR", p.display(), e)),
            }
            continue;
        }
        if !md.is_file() {
            continue;
        }
        match read_file_safe(&p, sh.cfg.limits.max_file_size, &sh.cfg.tmpdir) {
            Ok(d) => {
                let hits = scan_data_impl(sh, &d, allmatch);
                if !hits.is_empty() {
                    for name in hits {
                        out.push(format!("{}: {} FOUND", p.display(), name));
                    }
                    if !cont {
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

/// Read one command without read-ahead buffering so `FILDES` SCM_RIGHTS ancillary
/// data is never consumed prematurely. Rejects commands longer than `MAX_CMD_LEN`.
fn read_command(r: &mut ClientStream) -> Result<Option<(String, u8)>> {
    let mut first = [0u8; 1];
    if r.read(&mut first)? == 0 {
        return Ok(None);
    }
    let (delim, mut buf) = match first[0] {
        b'z' => (0u8, Vec::with_capacity(64)),
        b'n' => (b'\n', Vec::with_capacity(64)),
        c => (b'\n', vec![c]),
    };
    let mut b = [0u8; 1];
    loop {
        if buf.len() >= MAX_CMD_LEN {
            bail!("command line exceeds {MAX_CMD_LEN} bytes");
        }
        let n = r.read(&mut b)?;
        if n == 0 {
            break;
        }
        if b[0] == delim {
            break;
        }
        buf.push(b[0]);
    }
    let cmd = String::from_utf8_lossy(&buf).trim_end_matches(['\r', '\n']).to_string();
    Ok(Some((cmd, delim)))
}

fn handle(mut stream: ClientStream, sh: &Shared) -> Result<()> {
    let mut session = false;
    let mut req_id = 0u64;
    loop {
        let Some((cmd, delim)) = read_command(&mut stream)? else { return Ok(()) };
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
                let (_, db) = sh.current();
                let (v, d) = db_version(&db);
                replies.push(format!("clamlite {}/{}/{}", env!("CARGO_PKG_VERSION"), v, d));
            }
            "VERSIONCOMMANDS" => {
                let (_, db) = sh.current();
                let (v, d) = db_version(&db);
                replies.push(format!(
                    "clamlite {}/{}/{}| COMMANDS: SCAN CONTSCAN MULTISCAN ALLMATCHSCAN INSTREAM FILDES PING VERSION RELOAD SHUTDOWN STATS IDSESSION END",
                    env!("CARGO_PKG_VERSION"),
                    v,
                    d
                ));
            }
            "RELOAD" => match sh.reload(true) {
                Ok(_) => replies.push("RELOADING".into()),
                Err(e) => replies.push(format!("RELOAD failed: {e} ERROR")),
            },
            "SHUTDOWN" => {
                sh.shutdown.store(true, Ordering::SeqCst);
                SIG_SHUTDOWN.store(true, Ordering::SeqCst);
                if let Some(p) = &sh.cfg.unix_socket {
                    let _ = std::fs::remove_file(p);
                }
                log("shutdown requested");
                std::process::exit(0);
            }
            "STATS" => {
                let hits = sh.cache.hits.load(Ordering::Relaxed);
                let misses = sh.cache.misses.load(Ordering::Relaxed);
                replies.push(format!(
                    "POOLS: 1\n\nSTATE: VALID PRIMARY\nTHREADS: max {}\nUPTIME: {}s\nSCANS: {}\nFOUND: {}\nCACHE: entries {} hits {} misses {}\nMEMSTATS: {}\nEND",
                    sh.cfg.threads,
                    sh.started.elapsed().as_secs(),
                    sh.scans.load(Ordering::Relaxed),
                    sh.found.load(Ordering::Relaxed),
                    sh.cache.len(),
                    hits,
                    misses,
                    crate::memstats()
                ));
            }
            "IDSESSION" => {
                session = true;
                close = false;
                req_id = 0;
            }
            "END" => return Ok(()),
            "INSTREAM" => match read_instream(&mut stream, sh)? {
                None => {
                    replies.push("INSTREAM size limit exceeded. ERROR".into());
                    close = true;
                }
                Some(d) => {
                    let hits = scan_data_impl(sh, &d, false);
                    if let Some(name) = hits.into_iter().next() {
                        replies.push(format!("stream: {name} FOUND"));
                    } else {
                        replies.push("stream: OK".into());
                    }
                }
            },
            "FILDES" => match stream.unix_fd() {
                None => replies.push("FILDES requires a Unix domain socket. ERROR".into()),
                Some(sock_fd) => match recv_fd(sock_fd) {
                    Err(e) => replies.push(format!("FILDES: {e} ERROR")),
                    Ok(owned_fd) => {
                        let raw = owned_fd.as_raw_fd();
                        let file = File::from(owned_fd);
                        match read_open_file_safe(file, sh.cfg.limits.max_file_size, &sh.cfg.tmpdir) {
                            Ok(d) => {
                                let hits = scan_data_impl(sh, &d, false);
                                if let Some(name) = hits.into_iter().next() {
                                    replies.push(format!("fd[{raw}]: {name} FOUND"));
                                } else {
                                    replies.push(format!("fd[{raw}]: OK"));
                                }
                            }
                            Err(e) => replies.push(format!("fd[{raw}]: {e} ERROR")),
                        }
                    }
                },
            },
            "SCAN" | "CONTSCAN" | "MULTISCAN" | "ALLMATCHSCAN" if !arg.is_empty() => {
                if sh.cfg.sandbox == SandboxMode::Strict {
                    replies.push(format!("{arg}: Path scanning disabled in strict sandbox mode. ERROR"));
                } else {
                    replies = scan_path(sh, Path::new(&arg), verb.as_str());
                }
            }
            _ => {
                replies.push("UNKNOWN COMMAND".into());
                close = true;
            }
        }
        for line in replies {
            if session {
                write!(stream, "{req_id}: ")?;
            }
            stream.write_all(line.as_bytes())?;
            stream.write_all(&[delim])?;
        }
        stream.flush()?;
        if close {
            return Ok(());
        }
    }
}

pub fn serve(cfg: Config) -> Result<()> {
    install_signals_and_harden();
    let db = Arc::new(Db::open(&cfg.db_path)?);
    let (v, d) = db_version(&db);
    log(&format!("database {} loaded (version {v}, {d}); cache={} entries", cfg.db_path.display(), cfg.cache_size));

    // Bind ALL listeners BEFORE applying Landlock (so Landlock can block all future bind/connect!)
    let unix_listener = if let Some(p) = cfg.unix_socket.clone() {
        if p.exists() {
            if UnixStream::connect(&p).is_ok() {
                bail!("{} is in use by another server", p.display());
            }
            std::fs::remove_file(&p)?;
        }
        let l = UnixListener::bind(&p).with_context(|| format!("binding {}", p.display()))?;
        if let Some(mode) = cfg.socket_mode {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode))
                .with_context(|| format!("chmod {:o} {}", mode, p.display()))?;
        }
        log(&format!("listening on {}", p.display()));
        Some(l)
    } else {
        None
    };
    let tcp_listener = if let Some(addr) = cfg.tcp.clone() {
        let l = TcpListener::bind(&addr).with_context(|| format!("binding {addr}"))?;
        log(&format!("listening on tcp {addr}"));
        Some(l)
    } else {
        None
    };
    let http_listener = if let Some(addr) = cfg.http.clone() {
        let l = TcpListener::bind(&addr).with_context(|| format!("binding http {addr}"))?;
        log(&format!("listening on http {addr}"));
        Some(l)
    } else {
        None
    };
    if unix_listener.is_none() && tcp_listener.is_none() && http_listener.is_none() {
        bail!("no listener configured (use --socket, --tcp, and/or --http)");
    }

    // Apply Linux Landlock self-sandbox BEFORE spawning worker/listener threads so every thread inherits it!
    let restrict_fs = cfg.sandbox == SandboxMode::Strict || (unix_listener.is_none() && tcp_listener.is_none());
    let db_dir = cfg.db_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let mut ro_paths: Vec<&Path> = vec![db_dir, cfg.db_path.as_path()];
    ro_paths.dedup();
    let rw_tmp: Vec<&Path> = vec![cfg.tmpdir.as_path()];
    let sock_dir_owned = cfg.unix_socket.as_ref().and_then(|p| p.parent().map(|d| d.to_path_buf()));
    let sock_dirs: Vec<&Path> = sock_dir_owned.as_deref().into_iter().collect();
    let sb = sandbox::apply(cfg.sandbox, restrict_fs, &ro_paths, &rw_tmp, &sock_dirs)?;
    let sandbox_status = if sb.active {
        let mut caps = Vec::new();
        if sb.fs_restricted { caps.push("fs"); }
        if sb.net_restricted { caps.push("no-net"); }
        if sb.scope_restricted { caps.push("scope"); }
        format!("landlock-v{}({})", sb.abi, caps.join(","))
    } else {
        "off".to_string()
    };
    log(&format!("sandbox: {sandbox_status}"));

    let threads = cfg.threads.max(1);
    let cache = ResultCache::new(cfg.cache_size);
    let sh = Arc::new(Shared {
        cfg,
        db: RwLock::new((1, db)),
        cache,
        shutdown: AtomicBool::new(false),
        scans: AtomicU64::new(0),
        found: AtomicU64::new(0),
        started: Instant::now(),
        sandbox_status,
    });

    let (tx, rx) = mpsc::sync_channel::<ClientStream>(threads * 4);
    let rx = Arc::new(Mutex::new(rx));
    for _ in 0..threads {
        let rx = rx.clone();
        let sh = sh.clone();
        std::thread::spawn(move || loop {
            let s = match rx.lock().unwrap().recv() {
                Ok(s) => s,
                Err(_) => return,
            };
            let res = match s {
                ClientStream::Http(ts) => crate::http::handle_http(ts, &sh),
                other => handle(other, &sh),
            };
            if let Err(e) = res {
                log(&format!("connection error: {e:#}"));
            }
        });
    }

    // Database watcher + SIGHUP/SIGTERM monitor
    {
        let sh = sh.clone();
        std::thread::spawn(move || {
            let mut last_check = Instant::now();
            loop {
                std::thread::sleep(Duration::from_millis(250));
                if SIG_SHUTDOWN.load(Ordering::SeqCst) {
                    if let Some(p) = &sh.cfg.unix_socket {
                        let _ = std::fs::remove_file(p);
                    }
                    log("shutting down cleanly");
                    std::process::exit(0);
                }
                if SIG_RELOAD.swap(false, Ordering::SeqCst) {
                    if let Err(e) = sh.reload(true) {
                        log(&format!("SIGHUP reload failed: {e:#}"));
                    }
                    last_check = Instant::now();
                } else if !sh.cfg.check_interval.is_zero() && last_check.elapsed() >= sh.cfg.check_interval {
                    last_check = Instant::now();
                    if let Err(e) = sh.reload(false) {
                        log(&format!("database check failed: {e:#}"));
                    }
                }
            }
        });
    }

    let mut handles = Vec::new();
    let timeout = sh.cfg.read_timeout;
    if let Some(l) = unix_listener {
        let tx = tx.clone();
        handles.push(std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let _ = s.set_read_timeout(Some(timeout));
                let _ = s.set_write_timeout(Some(timeout));
                if tx.send(ClientStream::Unix(s)).is_err() {
                    return;
                }
            }
        }));
    }
    if let Some(l) = tcp_listener {
        let tx = tx.clone();
        handles.push(std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let _ = s.set_read_timeout(Some(timeout));
                let _ = s.set_write_timeout(Some(timeout));
                let _ = s.set_nodelay(true);
                if tx.send(ClientStream::Tcp(s)).is_err() {
                    return;
                }
            }
        }));
    }
    if let Some(l) = http_listener {
        let tx = tx.clone();
        handles.push(std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let _ = s.set_read_timeout(Some(timeout));
                let _ = s.set_write_timeout(Some(timeout));
                let _ = s.set_nodelay(true);
                if tx.send(ClientStream::Http(s)).is_err() {
                    return;
                }
            }
        }));
    }
    drop(tx);
    for h in handles {
        let _ = h.join();
    }
    Ok(())
}
