//! VBA macro signals, from the module source `ole2` has already decompressed (MS-OVBA 2.4.1).
//! The source is read the way the VBA language reference describes it: line continuations
//! (` _` at a line end) are joined, comments (`'` outside a string literal, `Rem`) and
//! `Attribute` lines are dropped, keywords are matched case-insensitively as whole words, and
//! string literals joined with `&` or `+` are read as one literal, so `"WScript." & "Shell"`
//! is seen as `WScript.Shell`. Facts are collected per VBA project (one OLE2 storage) and
//! turned into signals when the project is complete: an auto-run procedure alone or benign
//! automation alone scores low, the two together score high.

use super::{first_word, Collector, Sig};

/// Source read per module.
const MAX_SOURCE: usize = 1 << 20;
/// `Chr()` calls (all modules of a project) from which the project counts as obfuscated.
const CHR_CALLS: u32 = 20;
/// Base64 or hex characters in a row in one literal for `vba-long-literal`.
const LONG_LITERAL: usize = 200;

const AUTORUN: usize = 0;
const EXEC: usize = 1;
const DOWNLOAD: usize = 2;
/// A download that writes a file by itself (URLDownloadToFile, ...); not a signal of its own.
const DOWNLOAD_FILE: usize = 3;
const WRITE: usize = 4;
const API: usize = 5;
const CREATE: usize = 6;
const LITERAL: usize = 7;
const OBFUSCATION: usize = 8;
const FACTS: usize = 9;

/// Keyword tables are matched as word prefixes: `ShellExecute` also finds `ShellExecuteA`,
/// `URLDownloadToFile` also `URLDownloadToFileA`.
const PREFIX: bool = true;

/// Facts of one VBA project: the first evidence of each kind (`what (module)`).
#[derive(Default)]
pub(super) struct Project {
    facts: [Option<String>; FACTS],
    chr_calls: u32,
    chr_module: Option<String>,
}

/// Procedure names Office runs without a user action (document and workbook events, the
/// legacy auto macros) and ActiveX control events that fire when the document is shown.
const AUTORUN_NAMES: &[(&str, &str)] = &[
    ("autoopen", "AutoOpen"), ("autoexec", "AutoExec"), ("autoclose", "AutoClose"), ("autoexit", "AutoExit"), ("autonew", "AutoNew"),
    ("auto_open", "Auto_Open"), ("auto_close", "Auto_Close"), ("document_open", "Document_Open"), ("document_close", "Document_Close"),
    ("document_new", "Document_New"), ("workbook_open", "Workbook_Open"), ("workbook_activate", "Workbook_Activate"),
    ("workbook_beforeclose", "Workbook_BeforeClose"),
];
const AUTORUN_SUFFIXES: &[&str] = &["_layout", "_painted"];

const EXEC_WORDS: &[(&str, &str)] = &[
    ("wscript.shell", "WScript.Shell"), ("shell.application", "Shell.Application"), ("shellexecute", "ShellExecute"),
    ("win32_process", "Win32_Process"), ("winmgmts", "winmgmts"), ("createprocess", "CreateProcess"),
    ("powershell", "powershell"), ("pwsh", "pwsh"), ("mshta", "mshta"), ("rundll32", "rundll32"), ("regsvr32", "regsvr32"),
    ("cmd.exe", "cmd.exe"), ("cmd /c", "cmd /c"), ("cmd /k", "cmd /k"), ("wscript.exe", "wscript.exe"), ("cscript.exe", "cscript.exe"),
    ("certutil", "certutil"), ("bitsadmin", "bitsadmin"), ("schtasks", "schtasks"), ("macscript", "MacScript"),
    ("applescripttask", "AppleScriptTask"),
];
const DOWNLOAD_FILE_WORDS: &[(&str, &str)] = &[
    ("urldownloadtofile", "URLDownloadToFile"), ("downloadfile", "DownloadFile"), ("start-bitstransfer", "Start-BitsTransfer"),
    ("bitsadmin", "bitsadmin"),
];
const DOWNLOAD_WORDS: &[(&str, &str)] = &[
    ("xmlhttp", "XMLHTTP"), ("winhttp", "WinHttp"), ("internetopenurl", "InternetOpenUrl"), ("internetreadfile", "InternetReadFile"),
    ("net.webclient", "Net.WebClient"), ("downloadstring", "DownloadString"), ("invoke-webrequest", "Invoke-WebRequest"),
];
const WRITE_WORDS: &[(&str, &str)] = &[("adodb.stream", "ADODB.Stream"), ("savetofile", "SaveToFile"), ("put #", "Put #")];
/// Matched as prefixes (`virtualalloc` also finds `VirtualAllocEx`).
const API_WORDS: &[(&str, &str)] = &[
    ("virtualalloc", "VirtualAlloc"), ("virtualprotect", "VirtualProtect"), ("createthread", "CreateThread"),
    ("createremotethread", "CreateRemoteThread"), ("rtlmovememory", "RtlMoveMemory"), ("writeprocessmemory", "WriteProcessMemory"),
    ("ntallocatevirtualmemory", "NtAllocateVirtualMemory"), ("callwindowproc", "CallWindowProc"),
    ("enumsystemlocales", "EnumSystemLocales"), ("queueuserapc", "QueueUserAPC"),
];
const CREATE_WORDS: &[(&str, &str)] = &[("createobject", "CreateObject"), ("getobject", "GetObject")];
const OBFUSCATION_WORDS: &[(&str, &str)] = &[("strreverse", "StrReverse"), ("callbyname", "CallByName")];

/// Read one module (`module` is its stream name without `.vba`) into the project facts.
pub(super) fn module(p: &mut Project, src: &[u8], module: &str) {
    let (code, longest) = clean(&src[..src.len().min(MAX_SOURCE)]);
    let module = super::clip(module, 40);
    let mut note = |i: usize, what: &str| {
        if p.facts[i].is_none() {
            p.facts[i] = Some(format!("{what} ({module})"));
        }
    };
    if let Some(name) = autorun_procedure(&code) {
        note(AUTORUN, &name);
    }
    if let Some(w) = first_word(&code, EXEC_WORDS, PREFIX).or_else(|| shell_call(&code).then_some("Shell")) {
        note(EXEC, w);
    }
    if let Some(w) = first_word(&code, DOWNLOAD_FILE_WORDS, PREFIX) {
        note(DOWNLOAD, w);
        note(DOWNLOAD_FILE, w);
    } else if let Some(w) = first_word(&code, DOWNLOAD_WORDS, PREFIX) {
        note(DOWNLOAD, w);
    }
    if let Some(w) = first_word(&code, WRITE_WORDS, PREFIX).or_else(|| binary_write(&code).then_some("Open ... For Binary")) {
        note(WRITE, w);
    }
    if let Some(w) = first_word(&code, API_WORDS, PREFIX) {
        note(API, w);
    }
    if let Some(w) = first_word(&code, CREATE_WORDS, PREFIX) {
        note(CREATE, w);
    }
    if let Some(w) = first_word(&code, OBFUSCATION_WORDS, PREFIX) {
        note(OBFUSCATION, w);
    }
    if longest >= LONG_LITERAL {
        note(LITERAL, &format!("literal with {longest} base64/hex characters"));
    }
    let chr = chr_calls(&code);
    if chr > 0 {
        p.chr_calls = p.chr_calls.saturating_add(chr);
        p.chr_module.get_or_insert_with(|| module.clone());
    }
}

/// Turn the facts of a complete project into signals (object: the OLE2 storage at `depth`).
pub(super) fn finish(c: &mut Collector, p: &Project, depth: usize) {
    let f = |i: usize| p.facts[i].as_deref();
    let singles = [
        (AUTORUN, Sig::VbaAutoRun), (EXEC, Sig::VbaExec), (DOWNLOAD, Sig::VbaDownload), (WRITE, Sig::VbaWriteFile),
        (API, Sig::VbaApi), (CREATE, Sig::VbaCreateObject), (LITERAL, Sig::VbaLongLiteral), (OBFUSCATION, Sig::VbaObfuscation),
    ];
    for (i, sig) in singles {
        if let Some(d) = f(i) {
            c.add_at(sig, d, depth);
        }
    }
    if p.chr_calls >= CHR_CALLS {
        c.add_at(Sig::VbaChr, &format!("{} Chr() calls ({})", p.chr_calls, p.chr_module.as_deref().unwrap_or("")), depth);
    }
    let both = |a: Option<&str>, b: Option<&str>| a.zip(b).map(|(a, b)| format!("{a} + {b}"));
    let drop = f(DOWNLOAD_FILE).or_else(|| f(WRITE).and(f(DOWNLOAD)));
    for (combo, sig) in [
        (both(f(AUTORUN), f(EXEC)), Sig::VbaAutoExec),
        (both(f(AUTORUN), drop), Sig::VbaAutoDownload),
        (both(f(AUTORUN), f(API)), Sig::VbaAutoApi),
        (both(f(DOWNLOAD), f(EXEC)), Sig::VbaDownloadExec),
    ] {
        if let Some(d) = combo {
            c.add_at(sig, &d, depth);
        }
    }
}

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Position after a line continuation that starts at `i` (`_`, blanks, end of line), if any.
fn continuation(src: &[u8], i: usize) -> Option<usize> {
    if src.get(i) != Some(&b'_') || (i > 0 && !matches!(src[i - 1], b' ' | b'\t')) {
        return None;
    }
    let mut j = i + 1;
    while j < src.len() && matches!(src[j], b' ' | b'\t' | b'\r') {
        j += 1;
    }
    (j < src.len() && src[j] == b'\n').then_some(j + 1)
}

/// Skip blanks and line continuations.
fn skip_blank(src: &[u8], mut i: usize) -> usize {
    loop {
        while i < src.len() && matches!(src[i], b' ' | b'\t') {
            i += 1;
        }
        match continuation(src, i) {
            Some(j) => i = j,
            None => return i,
        }
    }
}

/// Lower-cased source with comments and `Attribute` lines removed, continuations joined and
/// concatenated literals merged; also the longest base64/hex run inside one literal.
fn clean(src: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(src.len());
    let mut longest = 0usize;
    let mut i = 0;
    let mut line_start = true;
    while i < src.len() {
        if line_start {
            line_start = false;
            while i < src.len() && matches!(src[i], b' ' | b'\t') {
                i += 1;
            }
            let rest = &src[i..src.len().min(i + 10)];
            let word = |w: &[u8]| rest.len() >= w.len() && rest[..w.len()].eq_ignore_ascii_case(w) && rest.get(w.len()).is_none_or(|&b| !is_ident(b));
            if word(b"rem") || word(b"attribute") {
                i = skip_comment(src, i);
                continue;
            }
        }
        // leading blanks may run to the end
        let Some(&b) = src.get(i) else { break };
        match b {
            b'\n' => {
                out.push(b'\n');
                line_start = true;
                i += 1;
            }
            b'\'' => i = skip_comment(src, i),
            b'_' if continuation(src, i).is_some() => {
                out.push(b' ');
                i = continuation(src, i).unwrap_or(src.len());
            }
            b'"' => {
                // a string literal; pieces joined by & or + continue it
                out.push(b'"');
                let mut run = 0usize;
                i += 1;
                while i < src.len() && src[i] != b'\n' {
                    let ch = src[i];
                    if ch == b'"' {
                        if src.get(i + 1) == Some(&b'"') {
                            out.extend_from_slice(b"\"\"");
                            run = 0;
                            i += 2;
                            continue;
                        }
                        let j = skip_blank(src, i + 1);
                        if j < src.len() && matches!(src[j], b'&' | b'+') {
                            let k = skip_blank(src, j + 1);
                            if src.get(k) == Some(&b'"') {
                                i = k + 1;
                                continue;
                            }
                        }
                        out.push(b'"');
                        i += 1;
                        break;
                    }
                    if ch.is_ascii_alphanumeric() || matches!(ch, b'+' | b'/' | b'=') {
                        run += 1;
                        longest = longest.max(run);
                    } else {
                        run = 0;
                    }
                    out.push(ch.to_ascii_lowercase());
                    i += 1;
                }
            }
            _ => {
                out.push(b.to_ascii_lowercase());
                i += 1;
            }
        }
    }
    (out, longest)
}

/// Position of the line end that closes a comment starting at `i` (a continuation continues it).
fn skip_comment(src: &[u8], mut i: usize) -> usize {
    while i < src.len() && src[i] != b'\n' {
        if let Some(j) = continuation(src, i) {
            i = j;
            continue;
        }
        i += 1;
    }
    i
}

/// The first `Sub`/`Function` whose name Office runs by itself.
fn autorun_procedure(code: &[u8]) -> Option<String> {
    for line in code.split(|&b| b == b'\n') {
        let mut l = line.trim_ascii_start();
        for kw in [&b"private "[..], b"public ", b"friend ", b"static "] {
            if let Some(r) = l.strip_prefix(kw) {
                l = r.trim_ascii_start();
            }
        }
        let Some(rest) = l.strip_prefix(b"sub ").or_else(|| l.strip_prefix(b"function ")) else { continue };
        let rest = rest.trim_ascii_start();
        let end = rest.iter().position(|&b| !is_ident(b)).unwrap_or(rest.len());
        let name = &rest[..end];
        if let Some((_, shown)) = AUTORUN_NAMES.iter().find(|(n, _)| name == n.as_bytes()) {
            return Some(shown.to_string());
        }
        if name.len() > 7 && AUTORUN_SUFFIXES.iter().any(|s| name.ends_with(s.as_bytes())) {
            return Some(String::from_utf8_lossy(name).into_owned());
        }
    }
    None
}

/// Whether positions, asked in increasing order, are inside a string literal (literals do not
/// span lines; `""` keeps the parity). Linear over all questions together.
struct InString {
    pos: usize,
    inside: bool,
}

impl InString {
    fn new() -> Self {
        InString { pos: 0, inside: false }
    }

    fn at(&mut self, code: &[u8], i: usize) -> bool {
        for &b in &code[self.pos.min(i)..i] {
            match b {
                b'"' => self.inside = !self.inside,
                b'\n' => self.inside = false,
                _ => {}
            }
        }
        self.pos = self.pos.max(i);
        self.inside
    }
}

/// A call of the VBA `Shell` function: `Shell "..."`, `Shell(...)`, `Shell x` (not `obj.Shell`,
/// not inside a string).
fn shell_call(code: &[u8]) -> bool {
    let mut quotes = InString::new();
    memchr::memmem::find_iter(code, b"shell").any(|i| {
        if (i > 0 && (is_ident(code[i - 1]) || code[i - 1] == b'.')) || quotes.at(code, i) {
            return false;
        }
        let mut j = i + 5;
        if code.get(j).is_some_and(|&b| is_ident(b) || b == b'.') {
            return false;
        }
        while code.get(j) == Some(&b' ') {
            j += 1;
        }
        code.get(j).is_some_and(|&b| b == b'(' || b == b'"' || b.is_ascii_alphabetic())
    })
}

/// `Open ... For Binary` other than `For Binary Access Read`.
fn binary_write(code: &[u8]) -> bool {
    let mut quotes = InString::new();
    memchr::memmem::find_iter(code, b"for binary").any(|i| {
        if quotes.at(code, i) {
            return false;
        }
        let rest = &code[i + 10..code.len().min(i + 40)];
        let rest = rest.trim_ascii_start();
        !rest.starts_with(b"access read")
    })
}

/// Calls of Chr, ChrW, ChrB (and the `$` forms).
fn chr_calls(code: &[u8]) -> u32 {
    let mut n = 0u32;
    let mut quotes = InString::new();
    for i in memchr::memmem::find_iter(code, b"chr") {
        if (i > 0 && is_ident(code[i - 1])) || quotes.at(code, i) {
            continue;
        }
        let mut j = i + 3;
        if matches!(code.get(j), Some(b'w' | b'b')) {
            j += 1;
        }
        if code.get(j) == Some(&b'$') {
            j += 1;
        }
        while code.get(j) == Some(&b' ') {
            j += 1;
        }
        if code.get(j) == Some(&b'(') {
            n += 1;
        }
    }
    n
}

