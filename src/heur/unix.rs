//! Linux, Unix, and cloud script heuristics: shell droppers, reverse shells, encoded pipe-to-shell
//! execution, persistence combos, cryptominers, PHP webshells, and Python obfuscated loaders.
//!
//! Designed for low overhead (single case-insensitive multi-pattern pass) and near-zero false
//! positives on clean Linux system scripts (`/usr/*`), `cpython`, and `tika`.

use super::{Collector, Sig};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use std::sync::OnceLock;

/// Maximum bytes of one text/script object scanned.
const MAX_SCAN: usize = 2 << 20;

// Fast marker bitflags
const DL: u32 = 1 << 0;
const CHMOD: u32 = 1 << 1;
const TEMP_DIR: u32 = 1 << 2;
const URL_HTTP: u32 = 1 << 3;
const PIPE_SH: u32 = 1 << 4;
const DEV_TCP: u32 = 1 << 5;
const MKFIFO: u32 = 1 << 6;
const NC_EXEC: u32 = 1 << 7;
const B64_DEC: u32 = 1 << 8;
const PERSIST: u32 = 1 << 9;
const MINER: u32 = 1 << 10;
const MINER_CTX: u32 = 1 << 11;
const PHP_TAG: u32 = 1 << 12;
const PHP_SUPER: u32 = 1 << 13;
const PHP_EXEC: u32 = 1 << 14;
const PHP_DECODE: u32 = 1 << 15;
const PY_EXEC: u32 = 1 << 16;
const PY_DECODE: u32 = 1 << 17;
const PY_SOCKET: u32 = 1 << 18;
const PY_STEAL: u32 = 1 << 19;
const WEBHOOK: u32 = 1 << 20;
const SELF_DEL: u32 = 1 << 21;
const KILL_COMP: u32 = 1 << 22;
const ARCH: u32 = 1 << 23;
const CLOUD_IMDS: u32 = 1 << 24;
const WEB_PERSIST: u32 = 1 << 25;
const PY_CTYPES: u32 = 1 << 26;

const MARKERS: &[(&str, u32)] = &[
    // Unix downloaders
    ("curl ", DL), ("curl\t", DL), ("wget ", DL), ("wget\t", DL),
    ("tftp ", DL), ("ftpget ", DL), ("busybox wget", DL), ("busybox tftp", DL),
    ("busybox ftpget", DL), ("lwp-download", DL),
    // Executable permission changes
    ("chmod +x", CHMOD), ("chmod a+x", CHMOD), ("chmod u+x", CHMOD),
    ("chmod 777", CHMOD), ("chmod 0777", CHMOD), ("chmod 755", CHMOD), ("chmod 0755", CHMOD),
    ("chmod 700", CHMOD), ("chmod 0700", CHMOD),
    // Temp / staging dirs
    ("/tmp/", TEMP_DIR), ("/var/tmp/", TEMP_DIR), ("/dev/shm/", TEMP_DIR), ("/var/run/", TEMP_DIR),
    ("cd /tmp", TEMP_DIR), ("cd /var/run", TEMP_DIR), ("cd /dev/shm", TEMP_DIR),
    // URLs
    ("http://", URL_HTTP), ("https://", URL_HTTP),
    // Pipe to shell
    ("| sh", PIPE_SH), ("|sh", PIPE_SH), ("| bash", PIPE_SH), ("|bash", PIPE_SH),
    ("| ash", PIPE_SH), ("| dash", PIPE_SH), ("| zsh", PIPE_SH),
    ("| /bin/sh", PIPE_SH), ("| /bin/bash", PIPE_SH),
    // Reverse shells
    ("/dev/tcp/", DEV_TCP), ("/dev/udp/", DEV_TCP),
    ("mkfifo ", MKFIFO),
    ("nc -e /bin/", NC_EXEC), ("nc -c /bin/", NC_EXEC), ("ncat -e /bin/", NC_EXEC),
    ("socat exec:", NC_EXEC),
    // Base64 decode
    ("base64 -d", B64_DEC), ("base64 --decode", B64_DEC), ("openssl base64 -d", B64_DEC),
    // Persistence / evasion
    ("crontab", PERSIST), ("/etc/rc.local", PERSIST), ("/etc/ld.so.preload", PERSIST),
    ("authorized_keys", PERSIST), ("systemctl enable", PERSIST), ("update-rc.d", PERSIST),
    ("chattr +i", PERSIST), ("iptables -f", PERSIST), ("history -c", PERSIST),
    ("histfile=/dev/null", PERSIST),
    // Cleanup & competitor killer
    ("rm -rf", SELF_DEL), ("rm -f ", SELF_DEL),
    ("pkill ", KILL_COMP), ("killall ", KILL_COMP),
    // Cryptominer
    ("xmrig", MINER), ("stratum+tcp://", MINER), ("stratum+ssl://", MINER),
    ("--donate-level", MINER_CTX), ("cryptonight", MINER_CTX), ("randomx", MINER_CTX),
    ("supportxmr", MINER_CTX), ("hashvault", MINER_CTX), ("nanopool", MINER_CTX),
    ("minexmr", MINER_CTX), ("moneroocean", MINER_CTX),
    // Multi-arch botnet tokens
    ("mipsel", ARCH), ("mpsl", ARCH), ("armv7", ARCH), ("arm7", ARCH),
    ("armv6", ARCH), ("arm6", ARCH), ("armv5", ARCH), ("arm5", ARCH),
    ("armv4", ARCH), ("arm4", ARCH), ("sh4", ARCH), ("powerpc", ARCH),
    ("sparc", ARCH), ("m68k", ARCH), ("aarch64", ARCH), ("i686", ARCH),
    ("i586", ARCH), ("x86_64", ARCH), ("mips", ARCH),
    // PHP webshell
    ("<?php", PHP_TAG), ("<?=", PHP_TAG),
    ("$_post[", PHP_SUPER), ("$_get[", PHP_SUPER), ("$_request[", PHP_SUPER),
    ("$_cookie[", PHP_SUPER), ("$_files[", PHP_SUPER), ("php://input", PHP_SUPER),
    ("eval(", PHP_EXEC), ("assert(", PHP_EXEC), ("system(", PHP_EXEC),
    ("passthru(", PHP_EXEC), ("shell_exec(", PHP_EXEC), ("proc_open(", PHP_EXEC),
    ("popen(", PHP_EXEC),
    ("base64_decode(", PHP_DECODE), ("gzinflate(", PHP_DECODE),
    ("gzuncompress(", PHP_DECODE), ("str_rot13(", PHP_DECODE),
    // Python loaders / reverse shells / stealers
    ("exec(", PY_EXEC),
    ("b64decode(", PY_DECODE), ("zlib.decompress(", PY_DECODE),
    ("marshal.loads(", PY_DECODE), ("lzma.decompress(", PY_DECODE),
    ("bz2.decompress(", PY_DECODE), ("codecs.decode(", PY_DECODE),
    ("socket.socket(", PY_SOCKET), ("os.dup2(", PY_SOCKET), ("pty.spawn(", PY_SOCKET),
    ("login data", PY_STEAL), ("local state", PY_STEAL), ("cryptunprotectdata", PY_STEAL),
    ("cookies.sqlite", PY_STEAL), ("chrome safe storage", PY_STEAL),
    ("discord.com/api/webhooks/", WEBHOOK), ("api.telegram.org/bot", WEBHOOK),
    // Cloud IMDS / container task-role credential theft
    ("aws_container_credentials_relative_uri", CLOUD_IMDS),
    ("169.254.169.254/latest/meta-data/iam/security-credentials", CLOUD_IMDS),
    ("169.254.170.2", CLOUD_IMDS),
    ("metadata.google.internal/computemetadata/v1/instance/service-accounts", CLOUD_IMDS),
    // Webroot persistence + reverse tunnel backdoor
    ("auto_prepend_file", WEB_PERSIST),
    // Python ctypes in-memory shellcode injection
    ("virtualalloc", PY_CTYPES), ("rtlmovememory", PY_CTYPES), ("createthread", PY_CTYPES),
];

fn ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(MARKERS.iter().map(|m| m.0))
            .expect("static unix heuristic markers")
    })
}

/// Skip HTML/XML/documentation prose when checking Unix shell commands unless a shebang is present.
fn looks_like_markup_doc(data: &[u8]) -> bool {
    let trim = data.iter().position(|&b| !b.is_ascii_whitespace()).map_or(&[][..], |i| &data[i..]);
    let head = &trim[..trim.len().min(32)];
    head.starts_with(b"<!DOCTYPE")
        || head.starts_with(b"<!doctype")
        || head.starts_with(b"<html")
        || head.starts_with(b"<HTML")
        || head.starts_with(b"<?xml")
}

/// True when `data` contains a public IPv4 literal URL (`http://A.B.C.D` or `tftp ... A.B.C.D`).
fn find_public_ip_url(data: &[u8]) -> Option<String> {
    for prefix in [&b"http://"[..], b"https://"] {
        for pos in memchr::memmem::find_iter(data, prefix).take(32) {
            let tail = &data[pos + prefix.len()..];
            if let Some(ip) = parse_public_ipv4_prefix(tail) {
                return Some(format!("{}{ip}", String::from_utf8_lossy(prefix)));
            }
        }
    }
    // Also check `tftp -g -r ... A.B.C.D` / `ftpget ... A.B.C.D`
    for line in data.split(|&b| b == b'\n').take(256) {
        let trim = trim_ascii_start(line);
        if trim.starts_with(b"#") {
            continue;
        }
        let low = trim.to_ascii_lowercase();
        if memchr::memmem::find(&low, b"tftp ").is_some() || memchr::memmem::find(&low, b"ftpget ").is_some() {
            for tok in trim.split(|&b| b.is_ascii_whitespace() || matches!(b, b';' | b'|' | b'&' | b'"' | b'\'')) {
                if let Some(ip) = parse_public_ipv4_prefix(tok) {
                    if ip.len() == tok.len() {
                        return Some(format!("tftp/ftpget {ip}"));
                    }
                }
            }
        }
    }
    None
}

fn parse_public_ipv4_prefix(s: &[u8]) -> Option<String> {
    let mut octets = [0u8; 4];
    let mut idx = 0usize;
    for (oi, slot) in octets.iter_mut().enumerate() {
        let start = idx;
        let mut val: u32 = 0;
        while idx < s.len() && s[idx].is_ascii_digit() && idx - start < 3 {
            val = val * 10 + (s[idx] - b'0') as u32;
            idx += 1;
        }
        if idx == start || val > 255 {
            return None;
        }
        *slot = val as u8;
        if oi < 3 {
            if s.get(idx) != Some(&b'.') {
                return None;
            }
            idx += 1;
        }
    }
    // Must end the host (port, slash, whitespace, quote, delimiter, or end)
    if let Some(&next) = s.get(idx) {
        if !matches!(next, b':' | b'/' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b';' | b')') {
            return None;
        }
    }
    let [a, b, _, _] = octets;
    // Exclude loopback, private RFC1918, unspecified, link-local, CGNAT, documentation/test-net, multicast/reserved
    let non_public = a == 0
        || a == 10
        || a == 127
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 192 && b == 0)
        || (a == 198 && (b == 18 || b == 19 || b == 51))
        || (a == 203 && b == 0)
        || a >= 224;
    if non_public {
        return None;
    }
    Some(format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3]))
}

fn trim_ascii_start(s: &[u8]) -> &[u8] {
    let i = s.iter().position(|&b| !b.is_ascii_whitespace()).unwrap_or(s.len());
    &s[i..]
}

fn word_before_ok(data: &[u8], start: usize, pat: &str) -> bool {
    let first = pat.as_bytes().first().copied().unwrap_or(0);
    if !(first.is_ascii_alphanumeric() || first == b'_') || start == 0 {
        return true;
    }
    let prev = data[start - 1];
    !(prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'-' || prev == b'.')
}

/// Check non-comment lines for `curl/wget ... | sh/bash` or `base64 -d | sh/bash` or reverse shells.
fn check_shell_lines(data: &[u8]) -> (Option<&'static str>, Option<&'static str>, Option<&'static str>) {
    let mut pipe_dl: Option<&'static str> = None;
    let mut pipe_b64: Option<&'static str> = None;
    let mut rev_shell: Option<&'static str> = None;
    for line in data.split(|&b| b == b'\n').take(1024) {
        let trim = trim_ascii_start(line);
        if trim.is_empty() || trim.starts_with(b"#") || trim.starts_with(b"//") || trim.starts_with(b"*") {
            continue;
        }
        let low = trim.to_ascii_lowercase();
        let has_sh_pipe = memchr::memmem::find(&low, b"| sh").is_some()
            || memchr::memmem::find(&low, b"|sh").is_some()
            || memchr::memmem::find(&low, b"| bash").is_some()
            || memchr::memmem::find(&low, b"|bash").is_some()
            || memchr::memmem::find(&low, b"| ash").is_some()
            || memchr::memmem::find(&low, b"| dash").is_some()
            || memchr::memmem::find(&low, b"| /bin/sh").is_some()
            || memchr::memmem::find(&low, b"| /bin/bash").is_some();
        if pipe_dl.is_none()
            && has_sh_pipe
            && (memchr::memmem::find(&low, b"curl ").is_some()
                || memchr::memmem::find(&low, b"wget ").is_some()
                || memchr::memmem::find(&low, b"fetch ").is_some())
            && (memchr::memmem::find(&low, b"http://").is_some() || memchr::memmem::find(&low, b"https://").is_some())
        {
            pipe_dl = Some("downloader piped directly to shell");
        }
        if pipe_b64.is_none()
            && (memchr::memmem::find(&low, b"base64 -d").is_some() || memchr::memmem::find(&low, b"base64 --decode").is_some())
            && (has_sh_pipe
                || memchr::memmem::find(&low, b"eval ").is_some()
                || memchr::memmem::find(&low, b"| python").is_some()
                || memchr::memmem::find(&low, b"| perl").is_some())
        {
            pipe_b64 = Some("base64 -d piped to shell/eval");
        }
        if rev_shell.is_none() {
            if (memchr::memmem::find(&low, b"/dev/tcp/").is_some() || memchr::memmem::find(&low, b"/dev/udp/").is_some())
                && (memchr::memmem::find(&low, b"bash -i").is_some()
                    || memchr::memmem::find(&low, b"sh -i").is_some()
                    || memchr::memmem::find(&low, b"0>&1").is_some()
                    || memchr::memmem::find(&low, b"0<&").is_some()
                    || (memchr::memmem::find(&low, b"<>/dev/tcp/").is_some()
                        && (memchr::memmem::find(&low, b"sh <&").is_some()
                            || memchr::memmem::find(&low, b"2>&1").is_some()
                            || memchr::memmem::find(&low, b"cat <&").is_some()
                            || memchr::memmem::find(&low, b"while read").is_some())))
            {
                rev_shell = Some("interactive shell redirected to /dev/tcp");
            } else if memchr::memmem::find(&low, b"mkfifo ").is_some()
                && (memchr::memmem::find(&low, b"nc ").is_some()
                    || memchr::memmem::find(&low, b"ncat ").is_some()
                    || memchr::memmem::find(&low, b"telnet ").is_some())
                && (memchr::memmem::find(&low, b"/bin/sh").is_some()
                    || memchr::memmem::find(&low, b"/bin/bash").is_some()
                    || memchr::memmem::find(&low, b"sh -i").is_some())
            {
                rev_shell = Some("mkfifo + netcat/telnet reverse shell");
            } else if memchr::memmem::find(&low, b"nc -e /bin/").is_some()
                || memchr::memmem::find(&low, b"nc -c /bin/").is_some()
                || memchr::memmem::find(&low, b"ncat -e /bin/").is_some()
                || (memchr::memmem::find(&low, b"socat ").is_some()
                    && memchr::memmem::find(&low, b"exec:").is_some()
                    && memchr::memmem::find(&low, b"tcp:").is_some())
            {
                rev_shell = Some("netcat/socat -e shell");
            }
        }
        if pipe_dl.is_some() && pipe_b64.is_some() && rev_shell.is_some() {
            break;
        }
    }
    (pipe_dl, pipe_b64, rev_shell)
}

/// True if `data` appears to execute a downloaded file (`./name`, `sh name`, `/tmp/name`, `nohup`).
fn has_unix_exec(data: &[u8]) -> bool {
    for line in data.split(|&b| b == b'\n').take(1024) {
        let trim = trim_ascii_start(line);
        if trim.is_empty() || trim.starts_with(b"#") {
            continue;
        }
        if memchr::memmem::find(trim, b"./").is_some()
            || memchr::memmem::find(trim, b"nohup ").is_some()
            || memchr::memmem::find(trim, b"sh /tmp/").is_some()
            || memchr::memmem::find(trim, b"bash /tmp/").is_some()
            || memchr::memmem::find(trim, b"/tmp/.").is_some()
            || memchr::memmem::find(trim, b"/var/tmp/").is_some()
            || memchr::memmem::find(trim, b"/dev/shm/").is_some()
            || memchr::memmem::find(trim, b" > /dev/null").is_some()
            || memchr::memmem::find(trim, b">/dev/null").is_some()
        {
            return true;
        }
    }
    false
}

/// Longest base64 or hex-escape literal run in a script (fast single pass).
fn longest_b64_or_hex(data: &[u8]) -> usize {
    let (mut best, mut b64, mut hex_esc, mut i) = (0usize, 0usize, 0usize, 0usize);
    while i < data.len() {
        let b = data[i];
        if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=') {
            b64 += 1;
        } else {
            best = best.max(b64);
            b64 = 0;
        }
        if b == b'\\' && i + 3 < data.len() && data[i + 1] == b'x' && data[i + 2].is_ascii_hexdigit() && data[i + 3].is_ascii_hexdigit() {
            hex_esc += 4;
            best = best.max(hex_esc);
            i += 4;
            continue;
        } else {
            hex_esc = 0;
        }
        i += 1;
    }
    best.max(b64)
}

/// Check if PHP superglobal appears near an exec/eval call or with obfuscated decode/upload.
fn check_php_webshell(data: &[u8]) -> Option<&'static str> {
    let low = data.to_ascii_lowercase();
    let has_super = memchr::memmem::find(&low, b"$_post[").is_some()
        || memchr::memmem::find(&low, b"$_get[").is_some()
        || memchr::memmem::find(&low, b"$_request[").is_some()
        || memchr::memmem::find(&low, b"$_cookie[").is_some()
        || memchr::memmem::find(&low, b"php://input").is_some();
    let exec_pats: &[&[u8]] = &[b"eval(", b"assert(", b"system(", b"passthru(", b"shell_exec(", b"proc_open(", b"popen("];
    // 1. Direct superglobal inside exec/eval/shell_exec/system/passthru: e.g. `system($_GET['c'])`
    if has_super {
        for pat in exec_pats {
            for pos in memchr::memmem::find_iter(&low, pat).take(16) {
                let win = &low[pos..low.len().min(pos + 160)];
                if memchr::memmem::find(win, b"$_post").is_some()
                    || memchr::memmem::find(win, b"$_get").is_some()
                    || memchr::memmem::find(win, b"$_request").is_some()
                    || memchr::memmem::find(win, b"$_cookie").is_some()
                    || memchr::memmem::find(win, b"php://input").is_some()
                    || memchr::memmem::find(win, b"base64_decode").is_some()
                    || memchr::memmem::find(win, b"gzinflate").is_some()
                {
                    return Some("PHP request input passed to code/command execution");
                }
            }
        }
        // Small PHP webshell (< 64 KiB) with both superglobal and shell_exec/passthru/system/proc_open
        if low.len() <= 65_536
            && (memchr::memmem::find(&low, b"shell_exec(").is_some()
                || memchr::memmem::find(&low, b"passthru(").is_some()
                || memchr::memmem::find(&low, b"proc_open(").is_some()
                || (memchr::memmem::find(&low, b"system(").is_some()
                    && (memchr::memmem::find(&low, b"move_uploaded_file(").is_some()
                        || memchr::memmem::find(&low, b"base64_decode(").is_some()
                        || memchr::memmem::find(&low, b"$_post[").is_some()
                        || memchr::memmem::find(&low, b"$_get[").is_some())))
        {
            return Some("PHP webshell with request superglobal and shell execution");
        }
    }
    // 2. Obfuscated eval(base64_decode / gzinflate / str_rot13) with a substantial payload
    if memchr::memmem::find(&low, b"eval(").is_some()
        && (memchr::memmem::find(&low, b"base64_decode(").is_some()
            || memchr::memmem::find(&low, b"gzinflate(").is_some()
            || memchr::memmem::find(&low, b"gzuncompress(").is_some()
            || memchr::memmem::find(&low, b"str_rot13(").is_some())
        && longest_b64_or_hex(data) >= 200
    {
        return Some("PHP obfuscated eval over decoded payload");
    }
    None
}

pub(super) fn inspect(c: &mut Collector, data: &[u8], d: usize) {
    let data = &data[..data.len().min(MAX_SCAN)];
    if data.len() < 16 || !super::script::looks_like_text(data) {
        return;
    }
    let mut seen = 0u32;
    let mut arch_mask = 0u32;
    let mut dl_pos: Vec<usize> = Vec::new();
    let mut chmod_pos: Vec<usize> = Vec::new();
    for m in ac().find_iter(data) {
        let pat_idx = m.pattern().as_usize();
        let (pat, flag) = MARKERS[pat_idx];
        if !word_before_ok(data, m.start(), pat) {
            continue;
        }
        seen |= flag;
        if flag == DL && dl_pos.len() < 64 {
            dl_pos.push(m.start());
        } else if flag == CHMOD && chmod_pos.len() < 64 {
            chmod_pos.push(m.start());
        } else if flag == ARCH {
            // Distinct architecture bucket by pattern index (fits in 32 bits)
            arch_mask |= 1u32 << ((pat_idx as u32) & 31);
        }
    }
    if seen == 0 {
        return;
    }

    let is_markup = looks_like_markup_doc(data);

    // 1. Unix shell dropper, pipe-to-shell, reverse shell, encoded exec, miner
    if !is_markup {
        let (pipe_dl, pipe_b64, rev_shell) = if seen & (PIPE_SH | DEV_TCP | MKFIFO | NC_EXEC | B64_DEC) != 0 {
            check_shell_lines(data)
        } else {
            (None, None, None)
        };

        if let Some(detail) = rev_shell {
            c.add_at(Sig::UnixReverseShell, detail, d);
        }

        let has_dl = seen & DL != 0;
        // Require download + chmod within 2 KiB of each other (excludes huge Makefiles with unrelated targets)
        let dl_near_chmod = dl_pos.iter().any(|&a| chmod_pos.iter().any(|&b| a.abs_diff(b) <= 2048));
        let has_url_or_tftp = seen & URL_HTTP != 0
            || memchr::memmem::find(data, b"tftp ").is_some()
            || memchr::memmem::find(data, b"ftpget ").is_some();

        let ip_url = if has_dl { find_public_ip_url(data) } else { None };
        let is_dropper = dl_near_chmod && has_url_or_tftp && has_unix_exec(data);

        if is_dropper {
            c.add_at(Sig::UnixShellDropper, "Unix downloader + chmod +x + execute", d);
        }
        if let Some(detail) = pipe_dl {
            c.add_at(Sig::UnixPipeShell, detail, d);
        }
        if let Some(ref ip) = ip_url {
            if is_dropper || pipe_dl.is_some() || dl_near_chmod || seen & (TEMP_DIR | PERSIST | SELF_DEL | ARCH) != 0 {
                c.add_at(Sig::UnixRawIpUrl, ip, d);
            }
        }
        let n_arch = arch_mask.count_ones();
        if n_arch >= 3 && has_dl && (dl_near_chmod || ip_url.is_some() || seen & TEMP_DIR != 0) {
            c.add_at(Sig::UnixMultiArch, &format!("{n_arch} distinct CPU architectures in download script"), d);
        }
        if seen & TEMP_DIR != 0 && (is_dropper || pipe_dl.is_some() || dl_near_chmod) {
            c.add_at(Sig::UnixTempStaging, "stages and runs payload in temporary directory", d);
        }
        if (seen & PERSIST != 0 || seen & KILL_COMP != 0 || (seen & SELF_DEL != 0 && (ip_url.is_some() || seen & TEMP_DIR != 0 || n_arch >= 3)))
            && (is_dropper || pipe_dl.is_some() || seen & MINER != 0 || (has_dl && ip_url.is_some()))
        {
            let why = if seen & PERSIST != 0 {
                "persistence/evasion with downloader"
            } else if seen & KILL_COMP != 0 {
                "process killer with downloader"
            } else {
                "self-cleanup (rm -rf/-f) with downloader"
            };
            c.add_at(Sig::UnixDropperPersist, why, d);
        }
        if let Some(detail) = pipe_b64 {
            let b64_len = longest_b64_or_hex(data);
            if b64_len >= 64 || has_dl || seen & (TEMP_DIR | PERSIST) != 0 {
                c.add_at(Sig::UnixEncodedExec, &format!("{detail} ({b64_len}-char encoded literal)"), d);
            }
        }
        if seen & MINER != 0 && (seen & (MINER_CTX | DL | PERSIST | CHMOD | KILL_COMP) != 0) {
            c.add_at(Sig::UnixMiner, "cryptominer (xmrig/stratum) with miner flags or dropper", d);
        }
    }

    // 2. PHP webshell
    if seen & PHP_TAG != 0 && seen & PHP_EXEC != 0 && seen & (PHP_SUPER | PHP_DECODE) != 0 {
        if let Some(detail) = check_php_webshell(data) {
            c.add_at(Sig::PhpWebshell, detail, d);
        }
    }

    // 3. Python obfuscated exec, marshal+zlib+b64 loader, ctypes shellcode, reverse shell, stealer
    if seen & PY_DECODE != 0 && !is_markup {
        let low = data.to_ascii_lowercase();
        let has_exec = seen & PY_EXEC != 0 || memchr::memmem::find(&low, b"importlib").is_some();
        // Collect positions of Python decode/decompress calls so unrelated mentions hundreds of KiB
        // apart in release notes/changelogs (e.g. Python's own NEWS/HISTORY) do not combine.
        let mut comp_pos = Vec::new();
        for pat in [b"zlib.decompress(".as_slice(), b"lzma.decompress(".as_slice(), b"marshal.loads(".as_slice()] {
            comp_pos.extend(memchr::memmem::find_iter(&low, pat).take(32));
        }
        let mut b64_pos = Vec::new();
        for pat in [b"b64decode(".as_slice(), b"b85decode(".as_slice(), b"b32decode(".as_slice(), b"b16decode(".as_slice(), b"codecs.decode(".as_slice()] {
            b64_pos.extend(memchr::memmem::find_iter(&low, pat).take(32));
        }
        let mut exec_pos = Vec::new();
        if has_exec {
            for pat in [b"exec(".as_slice(), b"eval(".as_slice(), b"compile(".as_slice(), b"importlib".as_slice()] {
                exec_pos.extend(memchr::memmem::find_iter(&low, pat).take(32));
            }
        }
        let nested_dec = comp_pos.iter().any(|&a| b64_pos.iter().any(|&b| a.abs_diff(b) <= 2048))
            || (!comp_pos.is_empty()
                && memchr::memmem::find(&low, b"marshal").is_some()
                && memchr::memmem::find(&low, b"zlib").is_some()
                && memchr::memmem::find(&low, b"base64").is_some()
                && data.len() <= 131_072);
        let exec_near_dec = exec_pos.iter().any(|&e| {
            comp_pos.iter().any(|&a| e.abs_diff(a) <= 2048)
                || b64_pos.iter().any(|&b| e.abs_diff(b) <= 2048)
        });
        let run = longest_b64_or_hex(data);
        if (exec_near_dec && ((nested_dec && run >= 80) || run >= 400)) || (nested_dec && run >= 400) {
            c.add_at(
                Sig::PyObfuscatedExec,
                &format!("Python obfuscated bytecode/payload execution ({run}-char encoded run)"),
                d,
            );
        }
    }
    if seen & PY_CTYPES != 0 && !is_markup {
        let low = data.to_ascii_lowercase();
        if memchr::memmem::find(&low, b"ctypes").is_some()
            && memchr::memmem::find(&low, b"virtualalloc").is_some()
            && (memchr::memmem::find(&low, b"createthread").is_some()
                || memchr::memmem::find(&low, b"rtlmovememory").is_some()
                || memchr::memmem::find(&low, b"shellcode").is_some())
        {
            c.add_at(Sig::PyObfuscatedExec, "Python ctypes VirtualAlloc + CreateThread/RtlMoveMemory shellcode loader", d);
        }
    }
    if seen & PY_SOCKET != 0 && !is_markup {
        let low = data.to_ascii_lowercase();
        if memchr::memmem::find(&low, b"socket.socket(").is_some()
            && memchr::memmem::find(&low, b"os.dup2(").is_some()
            && (memchr::memmem::find(&low, b"pty.spawn(").is_some()
                || memchr::memmem::find(&low, b"/bin/sh").is_some()
                || memchr::memmem::find(&low, b"/bin/bash").is_some())
        {
            c.add_at(Sig::PyReverseShell, "socket + os.dup2 + interactive shell", d);
        }
    }
    if seen & PY_STEAL != 0 && !is_markup {
        let low = data.to_ascii_lowercase();
        let has_cred = (memchr::memmem::find(&low, b"login data").is_some() && memchr::memmem::find(&low, b"local state").is_some())
            || memchr::memmem::find(&low, b"cryptunprotectdata").is_some()
            || memchr::memmem::find(&low, b"cookies.sqlite").is_some();
        let mac_chrome_steal = memchr::memmem::find(&low, b"chrome safe storage").is_some()
            && memchr::memmem::find(&low, b"sqlite3").is_some()
            && (memchr::memmem::find(&low, b"zipfile").is_some() || memchr::memmem::find(&low, b"login data").is_some());
        if (has_cred && seen & WEBHOOK != 0) || mac_chrome_steal {
            c.add_at(Sig::PyStealer, "browser/Keychain credential theft in Python script", d);
        }
    }

    // 4. Cloud IMDS / container task-role credential theft (AWS ECS/EC2, GCP metadata)
    if seen & CLOUD_IMDS != 0 && !is_markup && data.len() <= 65_536 {
        let low = data.to_ascii_lowercase();
        let is_sdk = memchr::memmem::find(&low, b"botocore").is_some()
            || memchr::memmem::find(&low, b"aws-sdk").is_some()
            || memchr::memmem::find(&low, b"google-cloud").is_some();
        let has_http = seen & URL_HTTP != 0
            || seen & DL != 0
            || memchr::memmem::find(&low, b"file_get_contents").is_some()
            || memchr::memmem::find(&low, b"urllib").is_some()
            || memchr::memmem::find(&low, b"requests.").is_some();
        if !is_sdk && has_http {
            c.add_at(Sig::CloudImdsTheft, "script fetches cloud instance/container IAM metadata credentials", d);
        }
    }

    // 5. Webroot auto_prepend_file persistence + reverse SSH/Dropbear tunnel backdoor
    if seen & WEB_PERSIST != 0 && !is_markup && data.len() <= 65_536 {
        let low = data.to_ascii_lowercase();
        if (memchr::memmem::find(&low, b".user.ini").is_some() || memchr::memmem::find(&low, b"/var/www/").is_some())
            && (memchr::memmem::find(&low, b"dropbear").is_some()
                || memchr::memmem::find(&low, b"ssh -r").is_some()
                || memchr::memmem::find(&low, b"reverse").is_some())
        {
            c.add_at(Sig::WebrootBackdoor, "PHP auto_prepend_file webroot persistence with reverse SSH/Dropbear tunnel", d);
        }
    }
}
