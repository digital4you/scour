//! Scour scanning daemon: HTTP/1.1 API (TCP and/or Unix domain socket) plus an
//! optional stateless `clamd` compatibility adapter (`INSTREAM`, `FILDES`, `PING`,
//! `VERSION`, `VERSIONCOMMANDS`, `STATS`, `RELOAD`, `SHUTDOWN`, `IDSESSION`/`END`).
//!
//! Security model:
//! - Zero host-filesystem path scanning over sockets (`SCAN`/`MULTISCAN` are intentionally
//!   absent), allowing Linux Landlock filesystem isolation to be enforced unconditionally.
//! - Safe file reading (`O_NOFOLLOW | O_NONBLOCK` + `fstat S_ISREG` + private spill
//!   copy instead of mmapping untrusted external files).
//! - Content-addressed BLAKE3 result cache, socket read + write timeouts, graceful
//!   `SIGTERM`/`SIGINT`/`SIGHUP` handling, and `PR_SET_NO_NEW_PRIVS`.

use crate::cache::{CachedResult, ResultCache};
use crate::db::Db;
use crate::engine::{AttachmentFinding, Limits, ScanReport, Scanner};
use crate::http::HttpConn;
use crate::sandbox::{self, SandboxMode};
use anyhow::{bail, Context, Result};
use memmap2::Mmap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{TcpListener, TcpStream};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

const MAX_CMD_LEN: usize = 4096;
const SPILL_AT: usize = 4 << 20;

static SIG_SHUTDOWN: AtomicBool = AtomicBool::new(false);
static SIG_RELOAD: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_term(_sig: libc::c_int) {
    SIG_SHUTDOWN.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
extern "C" fn handle_hup(_sig: libc::c_int) {
    SIG_RELOAD.store(true, Ordering::SeqCst);
}

fn install_signals_and_harden() {
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGTERM, handle_term as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, handle_term as *const () as libc::sighandler_t);
        libc::signal(libc::SIGHUP, handle_hup as *const () as libc::sighandler_t);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        #[cfg(target_os = "linux")]
        {
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        }
    }
}

pub struct Config {
    pub db_path: PathBuf,
    pub http: Option<String>,
    pub http_socket: Option<PathBuf>,
    pub socket_mode: Option<u32>,
    pub http_api_key: Option<String>,
    pub clamd_socket: Option<PathBuf>,
    pub clamd_tcp: Option<String>,
    pub sandbox: SandboxMode,
    pub threads: usize,
    pub limits: Limits,
    pub stream_max: u64,
    pub spill_max: u64,
    pub image_work_memory: u64,
    pub tmpdir: PathBuf,
    pub check_interval: Duration,
    pub read_timeout: Duration,
    pub cache_size: usize,
}

pub(crate) struct Shared {
    pub spill: SpillBudget,
    image_budget: crate::img::ImageBudget,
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
    Http(HttpConn),
    #[cfg(unix)]
    ClamdUnix(UnixStream),
    ClamdTcp(TcpStream),
}

enum ClamdConn {
    #[cfg(unix)]
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl Read for ClamdConn {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            #[cfg(unix)]
            ClamdConn::Unix(s) => s.read(buf),
            ClamdConn::Tcp(s) => s.read(buf),
        }
    }
}

impl Write for ClamdConn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            #[cfg(unix)]
            ClamdConn::Unix(s) => s.write(buf),
            ClamdConn::Tcp(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            #[cfg(unix)]
            ClamdConn::Unix(s) => s.flush(),
            ClamdConn::Tcp(s) => s.flush(),
        }
    }
}

#[cfg(unix)]
impl ClamdConn {
    fn unix_fd(&self) -> Option<RawFd> {
        match self {
            ClamdConn::Unix(s) => Some(s.as_raw_fd()),
            ClamdConn::Tcp(_) => None,
        }
    }
}

fn log(msg: &str) {
    eprintln!("scour: {msg}");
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
        let md = std::fs::metadata(&self.cfg.db_path)?;
        let id = crate::db::metadata_file_id(&md);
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

    fn cleanup_sockets(&self) {
        if let Some(p) = &self.cfg.http_socket {
            let _ = std::fs::remove_file(p);
        }
        if let Some(p) = &self.cfg.clamd_socket {
            let _ = std::fs::remove_file(p);
        }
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

pub(crate) struct SpillBudget {
    limit: u64,
    used: AtomicU64,
}

impl SpillBudget {
    pub(crate) fn new(limit: u64) -> Self {
        Self { limit, used: AtomicU64::new(0) }
    }

    pub(crate) fn max_upload(&self, stream_limit: u64) -> u64 {
        stream_limit.min(self.limit.max(SPILL_AT as u64))
    }
}

struct SpillLease<'a> {
    budget: &'a SpillBudget,
    bytes: u64,
}

impl SpillLease<'_> {
    fn reserve(&mut self, needed: u64) -> std::io::Result<()> {
        let extra = needed.saturating_sub(self.bytes);
        if extra > 0 {
            self.budget.used.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(extra).filter(|&n| n <= self.budget.limit)
            }).map_err(|_| std::io::Error::new(std::io::ErrorKind::StorageFull, "upload spill budget in use"))?;
            self.bytes = needed;
        }
        Ok(())
    }
}

impl Drop for SpillLease<'_> {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

pub(crate) struct Upload<'a> {
    pub data: Data,
    _lease: SpillLease<'a>,
}

pub(crate) struct UploadWriter<'a> {
    dir: &'a Path,
    lease: SpillLease<'a>,
    mem: Vec<u8>,
    file: Option<File>,
    len: u64,
}

impl<'a> UploadWriter<'a> {
    pub(crate) fn new(dir: &'a Path, budget: &'a SpillBudget, known_len: Option<u64>) -> Result<Self> {
        let mut writer = Self { dir, lease: SpillLease { budget, bytes: 0 }, mem: Vec::new(), file: None, len: 0 };
        if let Some(len) = known_len.filter(|&n| n > SPILL_AT as u64) {
            writer.lease.reserve(len)?;
            writer.file = Some(tempfile(dir)?);
        }
        Ok(writer)
    }

    pub(crate) fn append(&mut self, bytes: &[u8]) -> Result<()> {
        self.len = self.len.checked_add(bytes.len() as u64).context("upload length overflow")?;
        if self.len <= SPILL_AT as u64 && self.file.is_none() {
            self.mem.extend_from_slice(bytes);
            return Ok(());
        }
        self.lease.reserve(self.len)?;
        if self.file.is_none() {
            let mut f = tempfile(self.dir)?;
            f.write_all(&self.mem)?;
            self.mem = Vec::new();
            self.file = Some(f);
        }
        self.file.as_mut().unwrap().write_all(bytes)?;
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<Upload<'a>> {
        let data = match self.file {
            // The unlinked file belongs exclusively to this upload.
            Some(f) if self.len > 0 => Data::Map(unsafe { Mmap::map(&f)? }),
            _ => Data::Mem(self.mem),
        };
        Ok(Upload { data, _lease: self.lease })
    }
}

pub(crate) fn spill_full(err: &anyhow::Error) -> bool {
    err.downcast_ref::<std::io::Error>().is_some_and(|e| matches!(e.kind(),
        std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded))
}

/// Safely open and read an external file without TOCTOU or SIGBUS hazards (used by `scour scan` CLI):
/// - Opens with `O_NOFOLLOW | O_NONBLOCK` so symlinks aren't followed and FIFOs cannot block.
/// - Verifies `fstat` is a regular file.
/// - Copies into RAM (<= 4 MiB) or a private unlinked temp file (> 4 MiB), bounded by `max_file_size`.
pub fn read_file_safe(path: &Path, max_file_size: u64, tmpdir: &Path) -> Result<Data> {
    #[cfg(unix)]
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    #[cfg(not(unix))]
    let f = {
        let smd = std::fs::symlink_metadata(path)?;
        if smd.file_type().is_symlink() || !smd.file_type().is_file() {
            bail!("not a regular file");
        }
        std::fs::OpenOptions::new().read(true).open(path)?
    };
    let budget = SpillBudget::new(max_file_size);
    Ok(read_open_file_safe(f, max_file_size, tmpdir, &budget)?.map_or(Data::TooLarge, |u| u.data))
}

fn read_open_file_safe<'a>(mut f: File, max_file_size: u64, tmpdir: &'a Path, budget: &'a SpillBudget) -> Result<Option<Upload<'a>>> {
    let md = f.metadata()?;
    if !md.file_type().is_file() {
        bail!("not a regular file");
    }
    let len = md.len();
    if len > max_file_size {
        return Ok(None);
    }
    let _ = f.seek(SeekFrom::Start(0));
    let mut writer = UploadWriter::new(tmpdir, budget, Some(len))?;
    if len == 0 { return Ok(Some(writer.finish()?)); }
    let mut chunk = [0u8; 64 << 10];
    loop {
        let n = f.read(&mut chunk)?;
        if n == 0 { break; }
        if n as u64 > max_file_size - writer.len { return Ok(None); }
        writer.append(&chunk[..n])?;
    }
    Ok(Some(writer.finish()?))
}

/// Receive one file descriptor over a Unix domain socket via `SCM_RIGHTS` (`FILDES`).
#[cfg(unix)]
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

fn read_instream<'a>(r: &mut impl Read, sh: &'a Shared) -> Result<Option<Upload<'a>>> {
    let mut writer = UploadWriter::new(&sh.cfg.tmpdir, &sh.spill, None)?;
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
        if total > sh.spill.max_upload(sh.cfg.stream_max) {
            return Ok(None);
        }
        while len > 0 {
            let n = len.min(chunk.len());
            r.read_exact(&mut chunk[..n]).context("reading chunk")?;
            writer.append(&chunk[..n])?;
            len -= n;
        }
    }
    Ok(Some(writer.finish()?))
}

pub fn tempfile(dir: &Path) -> Result<File> {
    static N: AtomicU64 = AtomicU64::new(0);
    for _ in 0..100 {
        let p = dir.join(format!("scour-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // FILE_FLAG_DELETE_ON_CLOSE (0x04000000): automatically removed when closed
            opts.custom_flags(0x0400_0000);
        }
        match opts.open(&p) {
            Ok(f) => {
                #[cfg(unix)]
                std::fs::remove_file(&p).context("unlinking private spill file")?;
                return Ok(f);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| format!("creating temp file in {}", dir.display())),
        }
    }
    bail!("could not create temp file")
}

pub(crate) fn scan_slice_with_limits(sh: &Shared, slice: &[u8], allmatch: bool, limits: &Limits, attachment_details: bool) -> (ScanReport, String, bool, Vec<AttachmentFinding>) {
    let (db_gen, db) = sh.current();
    // Numeric scan limits are immutable for the lifetime of this daemon/cache.
    let policy = limits.alert_encrypted as u8
        | (limits.alert_macros as u8) << 1 | (limits.alert_pdf_js as u8) << 2
        | (limits.alert_svg_script as u8) << 3 | (limits.alert_polyglot as u8) << 4
        | (limits.alert_lnk as u8) << 5 | (limits.alert_exceeds_max as u8) << 6;
    let h = ResultCache::hash_data(slice);
    let hex_hash = crate::cvd::hex(&h);
    let detailed_mail = attachment_details && crate::filetype::detect(slice) == crate::filetype::Kind::Mail;
    let cacheable = sh.cache.is_enabled() && !detailed_mail;
    if cacheable {
        if let Some(CachedResult::Report(rep)) = sh.cache.get_for_policy(db_gen, allmatch, policy, slice.len() as u64, h) {
            sh.scans.fetch_add(1, Ordering::Relaxed);
            if !rep.matches.is_empty() {
                sh.found.fetch_add(1, Ordering::Relaxed);
            }
            return (rep, hex_hash, true, Vec::new());
        }
    }
    let mut scanner = Scanner::new(&db, limits);
    scanner.image_budget = Some(&sh.image_budget);
    let (rep, findings) = if detailed_mail { scanner.scan_email_report(slice) } else { (scanner.scan_report(slice, allmatch), Vec::new()) };
    sh.scans.fetch_add(1, Ordering::Relaxed);
    if !rep.matches.is_empty() {
        sh.found.fetch_add(1, Ordering::Relaxed);
    }
    if cacheable {
        sh.cache.insert_for_policy(db_gen, allmatch, policy, slice.len() as u64, h, CachedResult::Report(rep.clone()));
    }
    (rep, hex_hash, false, findings)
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
    scan_slice_with_limits(sh, data.as_slice(), allmatch, &sh.cfg.limits, false).0.matches
}

/// Read one clamd-compat command without read-ahead buffering so `FILDES` SCM_RIGHTS
/// ancillary data is never consumed prematurely.
fn read_command(r: &mut ClamdConn) -> Result<Option<(String, u8)>> {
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

fn handle_clamd(mut stream: ClamdConn, sh: &Shared) -> Result<()> {
    let mut session = false;
    let mut req_id = 0u64;
    loop {
        let Some((cmd, delim)) = read_command(&mut stream)? else { return Ok(()) };
        req_id += 1;
        let verb = cmd.split_whitespace().next().unwrap_or("");
        let mut replies: Vec<String> = Vec::new();
        let mut close = !session;
        match verb {
            "PING" => replies.push("PONG".into()),
            "VERSION" => {
                let (_, db) = sh.current();
                let (v, d) = db_version(&db);
                replies.push(format!("scour {}/{}/{}", env!("CARGO_PKG_VERSION"), v, d));
            }
            "VERSIONCOMMANDS" => {
                let (_, db) = sh.current();
                let (v, d) = db_version(&db);
                replies.push(format!(
                    "scour {}/{}/{}| COMMANDS: INSTREAM FILDES PING VERSION RELOAD SHUTDOWN STATS IDSESSION END",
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
                sh.cleanup_sockets();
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
            "INSTREAM" => match read_instream(&mut stream, sh) {
                Err(e) if spill_full(&e) => {
                    replies.push("Temporary upload capacity exhausted. ERROR".into());
                    close = true;
                }
                Err(e) => return Err(e),
                Ok(None) => {
                    replies.push("INSTREAM size limit exceeded. ERROR".into());
                    close = true;
                }
                Ok(Some(d)) => {
                    let hits = scan_data_impl(sh, &d.data, false);
                    if let Some(name) = hits.into_iter().next() {
                        replies.push(format!("stream: {name} FOUND"));
                    } else {
                        replies.push("stream: OK".into());
                    }
                }
            },
            "FILDES" => {
                #[cfg(unix)]
                match stream.unix_fd() {
                    None => replies.push("FILDES requires a Unix domain socket. ERROR".into()),
                    Some(sock_fd) => match recv_fd(sock_fd) {
                        Err(e) => replies.push(format!("FILDES: {e} ERROR")),
                        Ok(owned_fd) => {
                            let raw = owned_fd.as_raw_fd();
                            let file = File::from(owned_fd);
                            match read_open_file_safe(file, sh.cfg.limits.max_file_size, &sh.cfg.tmpdir, &sh.spill) {
                                Ok(d) => {
                                    let data = d.as_ref().map_or(&Data::TooLarge, |upload| &upload.data);
                                    let hits = scan_data_impl(sh, data, false);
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
                }
                #[cfg(not(unix))]
                replies.push("FILDES requires a Unix domain socket. ERROR".into());
            }
            "SCAN" | "CONTSCAN" | "MULTISCAN" | "ALLMATCHSCAN" => {
                replies.push("Path scanning is unsupported in scour; use INSTREAM, FILDES, or the HTTP API. ERROR".into());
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

#[cfg(unix)]
fn bind_unix_socket(p: &Path, mode: Option<u32>, label: &str) -> Result<UnixListener> {
    if p.exists() {
        if UnixStream::connect(p).is_ok() {
            bail!("{} is in use by another server", p.display());
        }
        std::fs::remove_file(p)?;
    }
    let l = UnixListener::bind(p).with_context(|| format!("binding {label} {}", p.display()))?;
    if let Some(m) = mode {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m))
            .with_context(|| format!("chmod {:o} {}", m, p.display()))?;
    }
    log(&format!("listening on {label} {}", p.display()));
    Ok(l)
}

pub fn serve(cfg: Config) -> Result<()> {
    install_signals_and_harden();
    let db = Arc::new(Db::open(&cfg.db_path)?);
    let (v, d) = db_version(&db);
    log(&format!("database {} loaded (version {v}, {d}); cache={} entries", cfg.db_path.display(), cfg.cache_size));

    // Bind ALL listeners BEFORE applying Landlock (so Landlock can block all future bind/connect!)
    let http_tcp = if let Some(addr) = cfg.http.clone() {
        let l = TcpListener::bind(&addr).with_context(|| format!("binding http {addr}"))?;
        log(&format!("listening on http {addr}"));
        Some(l)
    } else {
        None
    };
    #[cfg(unix)]
    let http_unix = if let Some(p) = cfg.http_socket.clone() {
        Some(bind_unix_socket(&p, cfg.socket_mode, "http-unix")?)
    } else {
        None
    };
    #[cfg(not(unix))]
    if cfg.http_socket.is_some() {
        bail!("--http-socket is not supported on this OS; use --http");
    }
    #[cfg(unix)]
    let clamd_unix = if let Some(p) = cfg.clamd_socket.clone() {
        Some(bind_unix_socket(&p, cfg.socket_mode, "clamd-compat")?)
    } else {
        None
    };
    #[cfg(not(unix))]
    if cfg.clamd_socket.is_some() {
        bail!("--clamd-socket is not supported on this OS; use --clamd-tcp");
    }
    let clamd_tcp = if let Some(addr) = cfg.clamd_tcp.clone() {
        let l = TcpListener::bind(&addr).with_context(|| format!("binding clamd-compat tcp {addr}"))?;
        log(&format!("listening on clamd-compat tcp {addr}"));
        Some(l)
    } else {
        None
    };
    #[cfg(unix)]
    let has_unix = http_unix.is_some() || clamd_unix.is_some();
    #[cfg(not(unix))]
    let has_unix = false;
    if http_tcp.is_none() && !has_unix && clamd_tcp.is_none() {
        bail!("no listener configured (use --http, --http-socket, --clamd-socket, and/or --clamd-tcp)");
    }

    // Apply Linux Landlock self-sandbox BEFORE spawning worker/listener threads so every thread inherits it!
    // Because scour serve never reads arbitrary host paths, FS restriction is ALWAYS active under Landlock.
    let db_dir = cfg.db_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let mut ro_paths: Vec<&Path> = vec![db_dir, cfg.db_path.as_path()];
    ro_paths.dedup();
    let rw_tmp: Vec<&Path> = vec![cfg.tmpdir.as_path()];
    let mut sock_dirs_owned: Vec<PathBuf> = Vec::new();
    for p in [&cfg.http_socket, &cfg.clamd_socket].into_iter().flatten() {
        if let Some(d) = p.parent() {
            if !sock_dirs_owned.iter().any(|x| x == d) {
                sock_dirs_owned.push(d.to_path_buf());
            }
        }
    }
    let sock_dirs: Vec<&Path> = sock_dirs_owned.iter().map(|p| p.as_path()).collect();
    let sb = sandbox::apply(cfg.sandbox, true, &ro_paths, &rw_tmp, &sock_dirs)?;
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
        spill: SpillBudget::new(cfg.spill_max),
        image_budget: crate::img::ImageBudget::new(cfg.image_work_memory),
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
                ClientStream::Http(conn) => crate::http::handle_http(conn, &sh),
                #[cfg(unix)]
                ClientStream::ClamdUnix(u) => handle_clamd(ClamdConn::Unix(u), &sh),
                ClientStream::ClamdTcp(t) => handle_clamd(ClamdConn::Tcp(t), &sh),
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
                    sh.cleanup_sockets();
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
    if let Some(l) = http_tcp {
        let tx = tx.clone();
        handles.push(std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let _ = s.set_read_timeout(Some(timeout));
                let _ = s.set_write_timeout(Some(timeout));
                let _ = s.set_nodelay(true);
                if tx.send(ClientStream::Http(HttpConn::Tcp(s))).is_err() {
                    return;
                }
            }
        }));
    }
    #[cfg(unix)]
    if let Some(l) = http_unix {
        let tx = tx.clone();
        handles.push(std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let _ = s.set_read_timeout(Some(timeout));
                let _ = s.set_write_timeout(Some(timeout));
                if tx.send(ClientStream::Http(HttpConn::Unix(s))).is_err() {
                    return;
                }
            }
        }));
    }
    #[cfg(unix)]
    if let Some(l) = clamd_unix {
        let tx = tx.clone();
        handles.push(std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let _ = s.set_read_timeout(Some(timeout));
                let _ = s.set_write_timeout(Some(timeout));
                if tx.send(ClientStream::ClamdUnix(s)).is_err() {
                    return;
                }
            }
        }));
    }
    if let Some(l) = clamd_tcp {
        let tx = tx.clone();
        handles.push(std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let _ = s.set_read_timeout(Some(timeout));
                let _ = s.set_write_timeout(Some(timeout));
                let _ = s.set_nodelay(true);
                if tx.send(ClientStream::ClamdTcp(s)).is_err() {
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
