//! Shortcut (`.lnk`) signals, from the string data `containers::extract_lnk_info` reads
//! (MS-SHLLINK 2.4 StringData, 2.3 LinkInfo, 2.5.4 EnvironmentVariableDataBlock). They split the
//! single `suspicious_lnk` flag (which stays as it is) into what the shortcut does.

use super::{first_word, lower, Collector, Sig};

const INTERPRETERS: &[(&str, &str)] = &[
    ("cmd.exe", "cmd.exe"), ("cmd", "cmd"), ("powershell", "powershell"), ("pwsh", "pwsh"), ("wscript", "wscript"),
    ("cscript", "cscript"), ("mshta", "mshta"), ("conhost", "conhost"), ("forfiles", "forfiles"),
];
const PROXIES: &[(&str, &str)] = &[
    ("rundll32", "rundll32"), ("regsvr32", "regsvr32"), ("msiexec", "msiexec"), ("certutil", "certutil"), ("bitsadmin", "bitsadmin"),
    ("wmic", "wmic"), ("curl", "curl"), ("wget", "wget"), ("cmstp", "cmstp"), ("installutil", "installutil"), ("msbuild", "msbuild"),
    ("odbcconf", "odbcconf"), ("regasm", "regasm"), ("regsvcs", "regsvcs"), ("msxsl", "msxsl"),
];
const DOWNLOADS: &[(&str, &str)] = &[
    ("downloadstring", "DownloadString"), ("downloadfile", "DownloadFile"), ("downloaddata", "DownloadData"),
    ("invoke-webrequest", "Invoke-WebRequest"), ("invoke-restmethod", "Invoke-RestMethod"), ("iwr", "iwr"), ("irm", "irm"),
    ("net.webclient", "Net.WebClient"), ("start-bitstransfer", "Start-BitsTransfer"), ("/transfer", "/transfer"),
    ("-urlcache", "-urlcache"), ("http://", "http://"), ("https://", "https://"), ("ftp://", "ftp://"),
];
const DOC_HINTS: &[&str] = &[
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".rtf", ".txt", ".jpg", ".png", "acrord32", "acrobat", "winword", "excel.exe",
    "msedge.exe", "wordpad",
];
const LONG_ARGS: usize = 260;
const PAD_LEAD: usize = 32;
const PAD_RUN: usize = 64;
const MAX_FIELD: usize = 64 << 10;

pub(super) fn inspect(c: &mut Collector, info: &crate::containers::LnkInfo, d: usize) {
    let target = lower(info.target.as_bytes(), MAX_FIELD);
    let args = lower(info.args.as_bytes(), MAX_FIELD);
    let mut both = target.clone();
    both.push(b' ');
    both.extend_from_slice(&args);
    let shown = |s: &str| super::clip(s.trim(), 60);
    let interp = first_word(&both, INTERPRETERS, false);
    let proxy = first_word(&both, PROXIES, false);
    if let Some(w) = interp {
        c.add_at(Sig::LnkInterpreter, &format!("{w}: {}", shown(&info.target)), d);
    }
    if let Some(w) = proxy {
        c.add_at(Sig::LnkLolbin, &format!("{w}: {}", shown(&info.target)), d);
    }
    if let Some(e) = encoded_arg(&args) {
        c.add_at(Sig::LnkEncoded, &e, d);
    }
    let n = info.args.chars().count();
    if n >= LONG_ARGS {
        c.add_at(Sig::LnkLongArgs, &format!("{n} characters"), d);
    }
    if let Some(w) = first_word(&args, DOWNLOADS, false) {
        c.add_at(Sig::LnkDownload, &format!("{w} in arguments"), d);
    }
    if interp.is_some() || proxy.is_some() {
        let icon = lower(info.icon.as_bytes(), MAX_FIELD);
        let name = lower(info.name.as_bytes(), MAX_FIELD);
        if let Some(h) = DOC_HINTS.iter().find(|h| memchr::memmem::find(&icon, h.as_bytes()).is_some() || memchr::memmem::find(&name, h.as_bytes()).is_some()) {
            c.add_at(Sig::LnkDocDisguise, &format!("{h} in icon or description: {}", shown(if info.icon.is_empty() { &info.name } else { &info.icon })), d);
        }
    }
    let ws = |ch: char| matches!(ch, ' ' | '\t' | '\r' | '\n' | '\u{00A0}');
    let lead = info.args.chars().take_while(|&ch| ws(ch)).count();
    let run = info.args.chars().fold((0usize, 0usize), |(best, r), ch| if ws(ch) { (best.max(r + 1), r + 1) } else { (best, 0) }).0;
    if lead >= PAD_LEAD || run >= PAD_RUN {
        c.add_at(Sig::LnkPadding, &format!("{} leading, {} in a row", lead, run), d);
    }
}

/// `-enc`/`-EncodedCommand` (any prefix of it, or `-ec`) followed by base64, or FromBase64String.
fn encoded_arg(args: &[u8]) -> Option<String> {
    if memchr::memmem::find(args, b"frombase64string").is_some() {
        return Some("FromBase64String".into());
    }
    let toks: Vec<&[u8]> = args.split(|b| b.is_ascii_whitespace()).filter(|t| !t.is_empty()).collect();
    for w in toks.windows(2) {
        let (opt, val) = (w[0], w[1]);
        if opt.len() < 2 || !matches!(opt[0], b'-' | b'/') {
            continue;
        }
        let name = &opt[1..];
        let is_enc = name == b"ec" || (!name.is_empty() && b"encodedcommand".starts_with(name));
        let val = val.trim_ascii_end();
        if is_enc && val.len() >= 20 && val.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')) {
            return Some(format!("{} with {} base64 characters", String::from_utf8_lossy(opt), val.len()));
        }
    }
    None
}
