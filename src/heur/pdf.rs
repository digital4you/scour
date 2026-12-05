//! PDF action signals (ISO 32000-1, 12.6 Actions: /OpenAction in the document catalog, /AA
//! additional actions, /S /JavaScript and /S /Launch action dictionaries; 7.11.4 embedded file
//! streams). The names are collected by `pdf::analyze_pdf_with` over the file and over the
//! object streams it decodes anyway; an open action given as an indirect reference is followed
//! when the referenced object is in the same buffer.

use super::{first_word, Collector, Sig, COMMANDS};
use aho_corasick::AhoCorasick;
use std::sync::OnceLock;

const MAX_MATCHES: usize = 20_000;
const MAX_RESOLVE: usize = 8;
const DICT_WINDOW: usize = 1024;
const OBJ_WINDOW: usize = 2048;
const LAUNCH_WINDOW: usize = 300;
/// Launch names examined (a catalog key and the action dictionary both say /Launch).
const MAX_LAUNCH: usize = 16;

/// What the actions of one PDF do.
#[derive(Default, Debug, Clone)]
pub struct PdfActions {
    /// How the open action reaches JavaScript.
    pub open_js: Option<String>,
    pub aa: bool,
    /// JavaScript anywhere (`/JS`, `/JavaScript`, also what `pdf` detected).
    pub js: bool,
    /// Text after the first launch action.
    pub launch: Option<String>,
    /// Command interpreter, script host or executable named by a launch action.
    pub launch_cmd: Option<String>,
    pub embedded: bool,
    resolved: usize,
    launches: usize,
}

fn names() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| AhoCorasick::new(["/OpenAction", "/AA", "/Launch", "/EmbeddedFile", "/JavaScript", "/JS"]).expect("static patterns"))
}

/// A PDF delimiter or white-space character (ends a name).
fn delim(b: Option<&u8>) -> bool {
    b.is_none_or(|&b| b.is_ascii_whitespace() || b"()<>[]{}/%".contains(&b) || b == 0)
}

fn has_js(w: &[u8]) -> bool {
    memchr::memmem::find(w, b"/JavaScript").is_some() || memchr::memmem::find_iter(w, b"/JS").any(|i| delim(w.get(i + 3)))
}

impl PdfActions {
    pub fn scan(buf: &[u8]) -> Self {
        let mut a = PdfActions::default();
        a.add(buf);
        a
    }

    /// Add the names found in one buffer (the file or a decoded object stream).
    pub fn add(&mut self, buf: &[u8]) {
        for m in names().find_iter(buf).take(MAX_MATCHES) {
            let (s, e) = (m.start(), m.end());
            let pat = m.pattern().as_usize();
            if pat != 3 && !delim(buf.get(e)) {
                continue;
            }
            match pat {
                0 => {
                    if self.open_js.is_none() && self.resolved < MAX_RESOLVE {
                        self.resolved += 1;
                        self.open_js = open_action_js(buf, e);
                    }
                }
                1 => self.aa = true,
                2 => {
                    if self.launch_cmd.is_none() && self.launches < MAX_LAUNCH {
                        self.launches += 1;
                        let w = &buf[e..buf.len().min(e + LAUNCH_WINDOW)];
                        let w = &w[..memchr::memmem::find(w, b"endobj").unwrap_or(w.len())];
                        let text: String = w.iter().map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { ' ' }).collect();
                        let low = text.to_ascii_lowercase();
                        self.launch_cmd = first_word(low.as_bytes(), COMMANDS, false).map(str::to_string).or_else(|| {
                            [".exe", ".bat", ".cmd", ".vbs", ".js", ".hta", ".ps1", ".scr"].iter().find(|x| find_ext(&low, x)).map(|x| x.to_string())
                        });
                        if self.launch.is_none() || self.launch_cmd.is_some() {
                            self.launch = Some(super::clip(text.split_whitespace().collect::<Vec<_>>().join(" ").as_str(), 60));
                        }
                    }
                }
                3 => self.embedded = true,
                _ => self.js = true,
            }
            let _ = s;
        }
    }
}

/// `.ext` followed by a non-letter (a file name in a launch dictionary).
fn find_ext(low: &str, ext: &str) -> bool {
    low.match_indices(ext).any(|(i, _)| low.as_bytes().get(i + ext.len()).is_none_or(|b| !b.is_ascii_alphanumeric()))
}

/// The open action at `pos` (after the name): an inline dictionary or `N G R` whose object has JavaScript.
fn open_action_js(buf: &[u8], pos: usize) -> Option<String> {
    let mut i = pos;
    while i < buf.len() && buf[i].is_ascii_whitespace() {
        i += 1;
    }
    if buf[i..].starts_with(b"<<") {
        let w = &buf[i..buf.len().min(i + DICT_WINDOW)];
        let w = &w[..memchr::memmem::find(w, b">>").map_or(w.len(), |e| e + 2)];
        return has_js(w).then(|| "open action dictionary runs JavaScript".to_string());
    }
    let num = |i: &mut usize| -> Option<u32> {
        let st = *i;
        while *i < buf.len() && buf[*i].is_ascii_digit() && *i - st < 10 {
            *i += 1;
        }
        let v = std::str::from_utf8(&buf[st..*i]).ok()?.parse().ok()?;
        while *i < buf.len() && buf[*i].is_ascii_whitespace() {
            *i += 1;
        }
        Some(v)
    };
    let obj = num(&mut i)?;
    let generation = num(&mut i)?;
    if buf.get(i) != Some(&b'R') {
        return None;
    }
    let header = format!("{obj} {generation} obj");
    let at = memchr::memmem::find_iter(buf, header.as_bytes()).find(|&p| p == 0 || !buf[p - 1].is_ascii_digit())?;
    let w = &buf[at..buf.len().min(at + OBJ_WINDOW)];
    let w = &w[..memchr::memmem::find(w, b"endobj").unwrap_or(w.len())];
    has_js(w).then(|| format!("open action object {obj} {generation} runs JavaScript"))
}

pub(super) fn inspect(c: &mut Collector, a: &PdfActions, d: usize) {
    if let Some(s) = &a.open_js {
        c.add_at(Sig::PdfOpenJs, s, d);
    } else if a.aa && a.js {
        c.add_at(Sig::PdfAaJs, "/AA and JavaScript", d);
    }
    if let Some(l) = &a.launch {
        c.add_at(Sig::PdfLaunch, l, d);
    }
    if let Some(cmd) = &a.launch_cmd {
        c.add_at(Sig::PdfLaunchCmd, &format!("{cmd} in launch action"), d);
    }
    if a.js && a.embedded {
        c.add_at(Sig::PdfJsEmbedded, "JavaScript and /EmbeddedFile", d);
    }
}
