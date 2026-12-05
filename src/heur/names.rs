//! Member and attachment names: double extensions, the right-to-left override, blank padding
//! before the extension, and the attachment names and password hints of a mail.

use super::{member_path, Collector, Sig};

/// Extensions Windows runs or opens with a script host or installer.
const EXEC_EXT: &[&str] = &[
    "exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "lnk", "ps1", "msi", "jar", "cpl", "scf",
];
/// Document and media extensions a disguised name shows before the real one.
const DECOY_EXT: &[&str] = &[
    "pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "rtf", "txt", "csv", "odt", "ods", "jpg", "jpeg", "png",
    "gif", "bmp", "tif", "tiff", "mp3", "mp4", "avi", "mov", "wav", "htm", "html", "eml", "msg",
];
/// Blanks before the extension from which a name counts as padded.
const PAD_BLANKS: usize = 5;

fn base_name(name: &str) -> &str {
    name.rsplit(['/', '\\']).next().unwrap_or(name)
}

fn is_blank(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{2800}' | '\u{3164}' | '\u{115F}' | '\u{FFA0}')
}

/// Extension of the base name (Windows ignores trailing dots and spaces).
fn ext_of(name: &str) -> Option<&str> {
    let b = base_name(name);
    // ISO 9660 file version (`NAME.EXT;1`)
    let b = match b.rsplit_once(';') {
        Some((n, v)) if !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit()) => n,
        _ => b,
    };
    let b = b.trim_end_matches(['.', ' ']);
    let (stem, ext) = b.rsplit_once('.')?;
    (!stem.is_empty() && !ext.is_empty()).then_some(ext)
}

pub(super) fn ext_is(name: &str, ext: &str) -> bool {
    ext_of(name).is_some_and(|e| e.eq_ignore_ascii_case(ext))
}

/// Script and HTML extensions (an OLE2 package stream with such a name is read as a script).
pub(super) fn is_script_name(name: &str) -> bool {
    const SCRIPT_EXT: &[&str] = &["js", "jse", "vbs", "vbe", "wsf", "wsh", "hta", "ps1", "bat", "cmd", "htm", "html", "svg", "csv"];
    ext_of(name).is_some_and(|e| SCRIPT_EXT.iter().any(|x| e.eq_ignore_ascii_case(x)))
}

pub(super) fn is_exec_name(name: &str) -> bool {
    ext_of(name).is_some_and(|e| EXEC_EXT.iter().any(|x| e.eq_ignore_ascii_case(x)))
}

/// Name signals of a member or attachment announced at `depth`.
pub(super) fn check(c: &mut Collector, name: &str, depth: usize) {
    let base = base_name(name);
    if base.contains('\u{202E}') {
        c.add(Sig::NameRtlo, &base.replace('\u{202E}', "[RLO]"), |c| member_path(c, depth, name));
    }
    if !is_exec_name(base) {
        return;
    }
    let trimmed = base.trim_end_matches(['.', ' ']);
    let Some((stem, _ext)) = trimmed.rsplit_once('.') else { return };
    let blanks = stem.chars().rev().take_while(|&c| is_blank(c)).count();
    let longest_run = stem.chars().fold((0usize, 0usize), |(best, run), c| if is_blank(c) { (best.max(run + 1), run + 1) } else { (best, 0) }).0;
    if blanks >= PAD_BLANKS || longest_run >= 2 * PAD_BLANKS {
        c.add(Sig::NameSpaces, &format!("{} ({} blanks)", collapse_blanks(base), longest_run.max(blanks)), |c| member_path(c, depth, name));
    }
    let stem = stem.trim_end_matches(is_blank);
    if let Some((first, decoy)) = stem.rsplit_once('.')
        && !first.is_empty()
        && DECOY_EXT.iter().any(|x| decoy.eq_ignore_ascii_case(x))
    {
        c.add(Sig::NameDoubleExt, &collapse_blanks(base), |c| member_path(c, depth, name));
    }
}

/// The name with runs of 3 or more blanks shown as `[N blanks]`.
fn collapse_blanks(s: &str) -> String {
    let mut out = String::new();
    let mut run = 0usize;
    for c in s.chars().chain(std::iter::once('\0')) {
        if is_blank(c) {
            run += 1;
            continue;
        }
        if run >= 3 {
            out.push_str(&format!("[{run} blanks]"));
        } else {
            out.extend(std::iter::repeat_n(' ', run));
        }
        run = 0;
        if c != '\0' {
            out.push(c);
        }
    }
    out
}

/// Mail bytes read for attachment names.
const MAX_MAIL_SCAN: usize = 16 << 20;
const MAX_NAMES: usize = 64;

/// `filename=` and `name=` parameters of `Content-Disposition` / `Content-Type` header lines
/// (RFC 2183, RFC 2045; RFC 2231 `name*=` values percent-decoded; RFC 2047 encoded words are
/// not decoded).
pub(super) fn mail_attachments(data: &[u8]) -> Vec<String> {
    let data = &data[..data.len().min(MAX_MAIL_SCAN)];
    let mut out = Vec::new();
    // Only such a header line and the folded lines after it are read: between them the search
    // jumps to the next line that starts with `c` or `C`.
    let mut lower = memchr::memmem::find_iter(data, b"\nc").map(|p| p + 1).peekable();
    let mut upper = memchr::memmem::find_iter(data, b"\nC").map(|p| p + 1).peekable();
    let mut start = 0;
    loop {
        let head = &data[start..data.len().min(start + 20)];
        if head.len() >= 13 && (head[..13].eq_ignore_ascii_case(b"content-type:") || (head.len() >= 20 && head.eq_ignore_ascii_case(b"content-disposition:"))) {
            loop {
                let end = memchr::memchr(b'\n', &data[start..]).map_or(data.len(), |e| start + e);
                if line_names(&data[start..end], &mut out) || end == data.len() {
                    return out;
                }
                start = end + 1;
                if !matches!(data.get(start), Some(b' ' | b'\t')) {
                    break;
                }
            }
            continue;
        }
        while lower.next_if(|&p| p <= start).is_some() {}
        while upper.next_if(|&p| p <= start).is_some() {}
        start = match (lower.peek(), upper.peek()) {
            (Some(&a), Some(&b)) => a.min(b),
            (Some(&a), None) | (None, Some(&a)) => a,
            (None, None) => return out,
        };
    }
}

/// The names of one header line into `out`; whether [`MAX_NAMES`] stops the search.
fn line_names(line: &[u8], out: &mut Vec<String>) -> bool {
    if line.len() < 6 {
        return false;
    }
    let mut from = 0;
    while let Some(r) = memchr::memchr2(b'n', b'N', &line[from..]) {
        let i = from + r;
        from = i + 1;
        if !line[i..].get(..4).is_some_and(|w| w.eq_ignore_ascii_case(b"name")) {
            continue;
        }
        if out.len() >= MAX_NAMES {
            return true;
        }
        let before = if i >= 4 && line[i - 4..i].eq_ignore_ascii_case(b"file") { i - 4 } else { i };
        if before > 0 && !matches!(line[before - 1], b';' | b' ' | b'\t') {
            continue;
        }
        let mut j = i + 4;
        let extended = line.get(j) == Some(&b'*');
        if extended {
            j += 1;
        }
        if line.get(j) != Some(&b'=') {
            continue;
        }
        j += 1;
        let raw = &line[j..];
        let v: &[u8] = if raw.first() == Some(&b'"') {
            let r = &raw[1..];
            &r[..memchr::memchr(b'"', r).unwrap_or(r.len())]
        } else {
            &raw[..raw.iter().position(|&b| matches!(b, b';' | b' ' | b'\t' | b'\r')).unwrap_or(raw.len())]
        };
        let v = if extended { percent_decode(v.splitn(3, |&b| b == b'\'').last().unwrap_or(v)) } else { v.to_vec() };
        let v = String::from_utf8_lossy(&v[..v.len().min(255)]).into_owned();
        if !v.is_empty() && !out.contains(&v) {
            out.push(v);
        }
    }

    false
}

fn percent_decode(v: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len());
    let mut i = 0;
    while i < v.len() {
        if v[i] == b'%'
            && i + 2 < v.len()
            && let Ok(b) = u8::from_str_radix(std::str::from_utf8(&v[i + 1..i + 3]).unwrap_or("x"), 16)
        {
            out.push(b);
            i += 3;
            continue;
        }
        out.push(v[i]);
        i += 1;
    }
    out
}

/// Words that introduce a password in mail text (lower case).
const PASSWORD_WORDS: &[&str] = &["password", "passwort", "passwd", "kennwort", "mot de passe", "contraseña", "senha", "wachtwoord", "parola", "pwd"];
/// Words skipped between the password word and the token.
const FILLER: &[&str] = &["the", "for", "zip", "archive", "file", "files", "attachment", "document", "lautet", "ist", "est", "is", "das", "der", "die", "und", "and", "you", "your", "open", "use", "pour", "le", "la", "les", "del", "para", "will", "be"];
const MAX_TEXT_SCAN: usize = 256 << 10;

/// `password: TOKEN` (a short token after a password word, with a digit or after `:`/`=`).
pub(super) fn password_hint(text: &[u8]) -> Option<String> {
    let low = super::lower(text, MAX_TEXT_SCAN);
    for w in PASSWORD_WORDS {
        for i in memchr::memmem::find_iter(&low, w.as_bytes()).take(16) {
            let start = i + w.len();
            let win = &low[start..low.len().min(start + 60)];
            let mut sep = false;
            let mut pos = 0;
            for tok in win.split(|&b| !(b.is_ascii_alphanumeric() || b"!#$%&*+-_@".contains(&b))) {
                let at = pos;
                pos += tok.len() + 1;
                if win[..at.min(win.len())].iter().any(|&b| b == b':' || b == b'=') {
                    sep = true;
                }
                if tok.len() < 3 || FILLER.iter().any(|f| tok == f.as_bytes()) {
                    continue;
                }
                if tok.len() <= 20 && (sep || tok.iter().any(u8::is_ascii_digit)) {
                    return Some(format!("{w} {}", String::from_utf8_lossy(tok)));
                }
                break;
            }
        }
    }
    None
}
