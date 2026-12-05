//! File type detection (mapped to ClamAV signature target numbers),
//! executable header parsing (PE, ELF, Mach-O) for EP/section-relative offsets,
//! and text/HTML normalization.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Any = 0,
    Pe = 1,
    Ole2 = 2,
    Html = 3,
    Mail = 4,
    Graphics = 5,
    Elf = 6,
    Text = 7,
    MachO = 9,
    Pdf = 10,
    Flash = 11,
    Java = 12,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Archive {
    Zip,
    Gzip,
    Bzip2,
    Xz,
    Tar,
    SevenZ,
    Zstd,
    Iso,
    Cpio,
    Cab,
    Tnef,
    Szdd,
    BinHex,
    Rar,
    Xar,
    Ar,
    Rpm,
    Lz4,
}

pub fn archive(b: &[u8]) -> Option<Archive> {
    if b.starts_with(b"PK\x03\x04")
        || b.starts_with(b"PK\x05\x06")
        || b.starts_with(b"PK\x07\x08PK\x03\x04")
        || b.starts_with(b"PK00PK\x03\x04")
    {
        Some(Archive::Zip)
    } else if b.starts_with(b"7z\xBC\xAF\x27\x1C") {
        Some(Archive::SevenZ)
    } else if crate::rar::is_rar(b) {
        Some(Archive::Rar)
    } else if b.starts_with(b"xar!") && b.len() >= 28 {
        Some(Archive::Xar)
    } else if b.starts_with(&[0x1f, 0x8b]) {
        Some(Archive::Gzip)
    } else if b.starts_with(b"BZh") && b.len() >= 10 && (b'1'..=b'9').contains(&b[3]) {
        Some(Archive::Bzip2)
    } else if b.starts_with(&[0xFD, b'7', b'z', b'X', b'Z', 0x00]) {
        Some(Archive::Xz)
    } else if b.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        Some(Archive::Zstd)
    } else if b.starts_with(&[0x04, 0x22, 0x4D, 0x18]) && b.len() >= 7 {
        Some(Archive::Lz4)
    } else if b.starts_with(b"!<arch>\n") && b.len() >= 68 {
        Some(Archive::Ar)
    } else if b.starts_with(&[0xED, 0xAB, 0xEE, 0xDB]) && b.len() >= 112 && matches!(b[4], 3 | 4) {
        Some(Archive::Rpm)
    } else if b.starts_with(b"MSCF\0\0\0\0") {
        Some(Archive::Cab)
    } else if b.starts_with(&[0x78, 0x9F, 0x3E, 0x22]) {
        Some(Archive::Tnef)
    } else if b.starts_with(b"SZDD\x88\xF0\x27\x33") {
        Some(Archive::Szdd)
    } else if crate::containers::is_cpio(b) {
        Some(Archive::Cpio)
    } else if crate::containers::is_binhex(b) {
        Some(Archive::BinHex)
    } else if b.len() >= 512 && &b[257..262] == b"ustar" {
        Some(Archive::Tar)
    } else if crate::containers::is_iso9660(b) {
        Some(Archive::Iso)
    } else {
        None
    }
}

/// Human-readable detected format label for `/scan` JSON metadata & policy checks.
pub fn detected_label(b: &[u8], kind: Kind) -> &'static str {
    if let Some(a) = archive(b) {
        return match a {
            Archive::Zip => "zip",
            Archive::SevenZ => "7z",
            Archive::Rar => "rar",
            Archive::Xar => "xar",
            Archive::Gzip => "gzip",
            Archive::Bzip2 => "bzip2",
            Archive::Xz => "xz",
            Archive::Zstd => "zstd",
            Archive::Tar => "tar",
            Archive::Iso => "iso",
            Archive::Cpio => "cpio",
            Archive::Cab => "cab",
            Archive::Tnef => "tnef",
            Archive::Szdd => "szdd",
            Archive::BinHex => "binhex",
            Archive::Ar => "ar",
            Archive::Rpm => "rpm",
            Archive::Lz4 => "lz4",
        };
    }
    if crate::containers::is_rtf(b) { return "rtf"; }
    if crate::containers::is_onenote(b) { return "onenote"; }
    if crate::containers::is_lnk(b) { return "lnk"; }
    match kind {
        Kind::Pe => "pe",
        Kind::Elf => "elf",
        Kind::MachO => "macho",
        Kind::Java => "java_class",
        Kind::Ole2 => "ole2",
        Kind::Pdf => "pdf",
        Kind::Flash => "swf",
        Kind::Mail => "mail",
        Kind::Html => {
            if crate::containers::detect_svg_script(b).0 { "svg" } else { "html" }
        }
        Kind::Graphics => {
            if b.starts_with(b"\x89PNG") { "png" }
            else if b.starts_with(&[0xFF, 0xD8, 0xFF]) { "jpeg" }
            else if b.starts_with(b"GIF8") { "gif" }
            else if b.starts_with(b"BM") { "bmp" }
            else if b.starts_with(b"RIFF") { "webp" }
            else { "tiff" }
        }
        Kind::Text => {
            if crate::containers::detect_svg_script(b).0 { "svg" } else { "text" }
        }
        Kind::Any => "binary",
    }
}

/// The file type with scour's built-in type rules (see `detect_with`).
pub fn detect(b: &[u8]) -> Kind {
    detect_with(b, FileTypes::builtin())
}

/// The file type of `b`. Executables, OLE2, PDF, Flash and images are recognised by scour's own
/// header checks. The choice between mail, HTML, text and other data follows what ClamAV does
/// with the file type rules `ft` (observed with `clamscan --debug --gen-json`):
/// 1. a fixed-offset magic rule that matches decides (mail, or a non-text type);
/// 2. the first 1024 bytes are text when every byte is printable ASCII, TAB, LF, FF, CR, BEL, BS,
///    ESC or >= 0x80; else UTF-16 when they start with a little-endian byte order mark, or when
///    no big-endian 16-bit unit at an even offset after the first is 0xFFFE or (without a
///    big-endian byte order mark) a zero byte followed by any other byte; else binary data;
/// 3. the body rules are matched within the first 1024 bytes (the whole match inside them), the
///    HTML rules also against the UTF-16 characters there (units at even offsets, little-endian
///    unless the data starts with a big-endian byte order mark); the highest class matched
///    decides (see `TypeClass`); HTML matched only in the UTF-16 characters is scanned raw as
///    text first, unless the data starts with a big-endian byte order mark;
/// 4. for text that is not UTF-16, the body rules for mail, HTML and other types (not those of
///    the lowest class or for embedded files) are then matched in the whole file (HTML found
///    there is scanned raw as text first, without the text normalisation);
/// 5. otherwise text and UTF-16 data are text, binary data is binary.
///
/// A GIF image with HTML in its first 1024 bytes is HTML as well; other images are not.
pub fn detect_with(b: &[u8], ft: &FileTypes) -> Kind {
    detect_type(b, ft).0
}

/// The type of `b` as `detect_with` decides it and, for HTML that ClamAV scans raw first as
/// another type (HTML found only by the whole-file search in text, or in a GIF image), that type.
pub fn detect_type(b: &[u8], ft: &FileTypes) -> (Kind, Option<Kind>) {
    if b.is_empty() {
        return (Kind::Any, None);
    }
    let head = &b[..b.len().min(TYPE_WINDOW)];
    if b.starts_with(b"MZ") && pe_offset(b).is_some() {
        return (Kind::Pe, None);
    }
    if b.starts_with(b"\x7fELF") {
        return (Kind::Elf, None);
    }
    if b.len() >= 8 && b.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) {
        // Java class files have major version >= 45; Mach-O fat binaries have a small arch count.
        let n = u32::from_be_bytes(b[4..8].try_into().unwrap());
        return (if n < 45 { Kind::MachO } else { Kind::Java }, None);
    }
    if b.len() >= 4 {
        let m = u32::from_le_bytes(b[..4].try_into().unwrap());
        if matches!(m, 0xFEEDFACE | 0xFEEDFACF | 0xCEFAEDFE | 0xCFFAEDFE) {
            return (Kind::MachO, None);
        }
    }
    if b.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        return (Kind::Ole2, None);
    }
    // A PDF header may follow up to 1 KiB of leading bytes, but a file that starts with an archive
    // magic is that archive (as in ClamAV): a PDF stored uncompressed in a ZIP or TAR does not make
    // the archive a PDF.
    if memchr::memmem::find(&b[..b.len().min(1024)], b"%PDF-").is_some() && (b.starts_with(b"%PDF-") || archive(b).is_none()) {
        return (Kind::Pdf, None);
    }
    if b.starts_with(b"FWS") || b.starts_with(b"CWS") || b.starts_with(b"ZWS") {
        return (Kind::Flash, None);
    }
    if b.starts_with(b"\x89PNG")
        || b.starts_with(&[0xFF, 0xD8, 0xFF])
        || b.starts_with(b"GIF8")
        || (b.starts_with(b"BM") && b.len() > 14)
        || (b.starts_with(b"RIFF") && b.get(8..12) == Some(b"WEBP"))
        || b.starts_with(b"II*\0")
        || b.starts_with(b"MM\0*")
    {
        if b.starts_with(b"GIF") && ft.body_class(head, true, true) == Some(TypeClass::Html) {
            return (Kind::Html, Some(Kind::Graphics));
        }
        return (Kind::Graphics, None);
    }
    if let Some(class) = ft.magic_class(b) {
        return (class.kind(), None);
    }
    let text = text_class(head);
    let wide = head.contains(&0).then(|| utf16_view(head));
    let narrow = ft.body_class(head, false, true);
    let wide = wide.and_then(|w| ft.body_class(&w, true, true));
    let class = narrow.max(wide);
    if class.is_none() && text == TextClass::Ascii && b.len() > head.len()
        && let Some(c) = ft.body_class(b, false, false)
    {
        return (c.kind(), (c == TypeClass::Html).then_some(Kind::Text));
    }
    match class {
        Some(TypeClass::Embedded) | None if text != TextClass::Binary => (Kind::Text, None),
        Some(TypeClass::Embedded) | None => (Kind::Any, None),
        // HTML found only in the UTF-16 characters is scanned raw as text first (not after a
        // big-endian byte order mark)
        Some(TypeClass::Html) if narrow < wide && !b.starts_with(b"\xfe\xff") => (Kind::Html, Some(Kind::Text)),
        Some(c) => (c.kind(), None),
    }
}

/// How many leading bytes decide between text and binary data (and are searched for HTML in UTF-16).
const TYPE_WINDOW: usize = 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TextClass {
    Ascii,
    Utf16,
    Binary,
}

fn text_byte(c: u8) -> bool {
    matches!(c, 0x07..=0x0a | 0x0c | 0x0d | 0x1b | 0x20..=0x7e | 0x80..)
}

fn text_class(head: &[u8]) -> TextClass {
    if head.iter().all(|&c| text_byte(c)) {
        TextClass::Ascii
    } else if head.starts_with(&[0xFF, 0xFE]) || head.chunks_exact(2).skip(1).all(|u| u != [0xFF, 0xFE] && (u[0] != 0 || text_byte(u[1]) || head.starts_with(&[0xFE, 0xFF]))) {
        TextClass::Utf16
    } else {
        TextClass::Binary
    }
}

/// The UTF-16 characters of `head` as bytes: a unit with a zero high byte gives its low byte, any
/// other unit 0xFF (which no ASCII marker matches).
fn utf16_view(head: &[u8]) -> Vec<u8> {
    let be = head.starts_with(&[0xFE, 0xFF]);
    head.chunks_exact(2)
        .map(|u| {
            let (lo, hi) = if be { (u[1], u[0]) } else { (u[0], u[1]) };
            if hi == 0 { lo } else { 0xFF }
        })
        .collect()
}

/// What a file type rule decides for scour, in rising precedence among body rule matches
/// (observed: a PDF or PE header loses to HTML, an embedded archive wins over HTML, Office XML
/// and XDP win over mail, mail wins over HTML).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum TypeClass {
    /// another type, decided by a body rule for anywhere in the first 1024 bytes only (PDF, PE)
    Low,
    Html,
    /// an embedded archive (self-extracting types): matched in the first 1024 bytes, it keeps
    /// the data text or binary
    Embedded,
    Mail,
    /// a type that is neither text, HTML nor mail (archives, images, Office XML, ...)
    Other,
}

impl TypeClass {
    fn kind(self) -> Kind {
        match self {
            TypeClass::Html => Kind::Html,
            TypeClass::Mail => Kind::Mail,
            TypeClass::Low | TypeClass::Embedded | TypeClass::Other => Kind::Any,
        }
    }

    fn code(self) -> char {
        match self {
            TypeClass::Low => 'L',
            TypeClass::Html => 'H',
            TypeClass::Embedded => 'E',
            TypeClass::Mail => 'M',
            TypeClass::Other => 'O',
        }
    }

    fn from_code(c: &str) -> Option<TypeClass> {
        match c {
            "L" => Some(TypeClass::Low),
            "H" => Some(TypeClass::Html),
            "E" => Some(TypeClass::Embedded),
            "M" => Some(TypeClass::Mail),
            "O" => Some(TypeClass::Other),
            _ => None,
        }
    }

    /// The class of a rule for the ClamAV file type `name`: a magic rule (`body` false) or a body
    /// rule for a fixed offset of another type gives `Other`; a body rule for anywhere (`*`) gives
    /// `Other` for Office XML and XDP, `Low` for PDF and PE, `Embedded` for self-extracting
    /// archives and installers, None (unused) for the rest.
    pub fn of_clamav_type(name: &str, body: bool, anywhere: bool) -> Option<TypeClass> {
        let t = name.strip_prefix("CL_TYPE_")?;
        match t {
            "HTML" | "HTML_UTF16" => Some(TypeClass::Html),
            "MAIL" | "MHTML" => Some(TypeClass::Mail),
            "ANY" => None,
            _ if !body || !anywhere => Some(TypeClass::Other),
            _ if t.starts_with("XML_") || t == "XDP" => Some(TypeClass::Other),
            "PDF" | "MSEXE" => Some(TypeClass::Low),
            _ if t.ends_with("SFX") || matches!(t, "NULSFT" | "AUTOIT" | "ISHIELD_MSI") => Some(TypeClass::Embedded),
            _ => None,
        }
    }
}

/// A body rule as `TypeRule::body_regex` gives it: regular expression, longest match, offset, and
/// its runs of literal bytes (in every match).
type BodyRegex = (String, Option<usize>, Option<(usize, usize)>, Vec<Vec<u8>>);

/// One file type rule in scour's form: `class:magictype:offset:pattern`, where class is a `TypeClass` code,
/// magictype 0 (hex bytes at a fixed offset) or 1 (a body pattern, offset `*`, `n` or `n,m`).
pub struct TypeRule<'a> {
    class: TypeClass,
    body: bool,
    off: &'a str,
    pat: &'a str,
}

impl<'a> TypeRule<'a> {
    pub fn new(class: TypeClass, magictype: &str, off: &'a str, pat: &'a str) -> Option<TypeRule<'a>> {
        let body = match magictype {
            "0" => false,
            "1" => true,
            _ => return None,
        };
        let r = TypeRule { class, body, off, pat };
        if body { r.body_regex()?; } else { r.magic()?; }
        Some(r)
    }

    fn parse(line: &'a str) -> Option<TypeRule<'a>> {
        let mut f = line.splitn(4, ':');
        let class = TypeClass::from_code(f.next()?)?;
        TypeRule::new(class, f.next()?, f.next()?, f.next()?)
    }

    pub fn line(&self) -> String {
        format!("{}:{}:{}:{}", self.class.code(), self.body as u8, self.off, self.pat)
    }

    fn magic(&self) -> Option<(usize, Vec<u8>)> {
        let off: usize = self.off.parse().ok().filter(|&o| o <= 1 << 20)?;
        let p = self.pat.as_bytes();
        if p.is_empty() || !p.len().is_multiple_of(2) || p.len() > 512 {
            return None;
        }
        let bytes = p.chunks(2).map(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()).collect::<Option<Vec<u8>>>()?;
        Some((off, bytes))
    }

    /// The rule as a regular expression (bytes, `.` matching any byte) with its longest match
    /// (None: unbounded) and its offset: None for `*` (anywhere), else (n, m) for `n` or `n,m`
    /// (the match starts within n..=n+m).
    fn body_regex(&self) -> Option<BodyRegex> {
        let (pat, span, lit) = body_pattern_regex(self.pat)?;
        if self.off == "*" {
            return Some((pat, span, None, lit));
        }
        let (a, m) = match self.off.split_once(',') {
            Some((a, m)) => (a.parse::<usize>().ok()?, m.parse::<usize>().ok()?),
            None => (self.off.parse::<usize>().ok()?, 0),
        };
        (a + m <= 1 << 16).then_some((pat, span, Some((a, m)), lit))
    }
}

/// A ClamAV body pattern (hex bytes, `??`, nibble wildcards, `(aa|bb)` alternatives, `*` and
/// `{n}`, `{n-m}`, `{-n}`, `{n-}` gaps) as a regular expression, with its longest match (None:
/// unbounded) and its runs of literal bytes, longest first; None for anything else.
fn body_pattern_regex(p: &str) -> Option<(String, Option<usize>, Vec<Vec<u8>>)> {
    const MAX_GAP: usize = 1 << 16;
    let b = p.as_bytes();
    let hexval = |c: u8| (c as char).to_digit(16).map(|v| v as u8);
    let byte = |h: u8, l: u8| -> Option<String> {
        Some(match (h, l) {
            (b'?', b'?') => ".".to_string(),
            (b'?', l) => {
                let l = hexval(l)?;
                format!("[{}]", (0..16u8).map(|x| format!("\\x{:02x}", x << 4 | l)).collect::<String>())
            }
            (h, b'?') => format!("[\\x{:02x}-\\x{:02x}]", hexval(h)? << 4, hexval(h)? << 4 | 15),
            (h, l) => format!("\\x{:02x}", hexval(h)? << 4 | hexval(l)?),
        })
    };
    let mut out = String::new();
    let mut i = 0;
    let mut bytes = 0usize;
    let mut span = Some(0usize);
    let (mut lits, mut run) = (Vec::new(), Vec::new());
    while i < b.len() {
        // a run of literal bytes ends at anything else
        let literal = b[i].is_ascii_hexdigit() && b.get(i + 1).is_some_and(u8::is_ascii_hexdigit);
        if !literal && !run.is_empty() {
            lits.push(std::mem::take(&mut run));
        }
        match b[i] {
            b'*' => {
                out.push_str(".*");
                span = None;
                i += 1;
            }
            b'{' => {
                let e = i + b[i..].iter().position(|&c| c == b'}')?;
                let g = std::str::from_utf8(&b[i + 1..e]).ok()?;
                let (lo, hi) = match g.split_once('-') {
                    None => (g.parse::<usize>().ok()?, Some(g.parse::<usize>().ok()?)),
                    Some(("", h)) => (0, Some(h.parse::<usize>().ok()?)),
                    Some((l, "")) => (l.parse::<usize>().ok()?, None),
                    Some((l, h)) => (l.parse::<usize>().ok()?, Some(h.parse::<usize>().ok()?)),
                };
                if lo > MAX_GAP || hi.is_some_and(|h| h < lo || h > MAX_GAP) {
                    return None;
                }
                match hi {
                    Some(h) => out.push_str(&format!(".{{{lo},{h}}}")),
                    None => out.push_str(&format!(".{{{lo},}}")),
                }
                span = span.zip(hi).map(|(s, h)| s + h);
                i = e + 1;
            }
            b'(' => {
                let e = i + b[i..].iter().position(|&c| c == b')')?;
                let mut alts = Vec::new();
                for alt in b[i + 1..e].split(|&c| c == b'|') {
                    if alt.is_empty() || alt.len() % 2 != 0 {
                        return None;
                    }
                    alts.push(alt.chunks(2).map(|h| byte(h[0], h[1])).collect::<Option<String>>()?);
                }
                span = span.map(|s| s + b[i + 1..e].split(|&c| c == b'|').map(|a| a.len() / 2).max().unwrap_or(0));
                out.push_str(&format!("(?:{})", alts.join("|")));
                bytes += 1;
                i = e + 1;
            }
            _ => {
                let (h, l) = (b[i], *b.get(i + 1)?);
                out.push_str(&byte(h, l)?);
                if literal { run.push(hexval(h)? << 4 | hexval(l)?); }
                bytes += 1;
                span = span.map(|s| s + 1);
                i += 2;
            }
        }
    }
    if !run.is_empty() { lits.push(run); }
    lits.sort_by_key(|l: &Vec<u8>| std::cmp::Reverse(l.len()));
    (bytes > 0).then_some((out, span, lits))
}

/// A body rule regular expression, built when first needed: until then, data without any of its
/// required literals cannot match and needs no regex (building all at `Db::open` cost more than
/// typing most files).
struct LazyRegex {
    src: String,
    /// Searchers for the literal byte runs of each alternative, longest first: a match contains
    /// all runs of one alternative (no alternatives if one has no literal byte).
    lits: Vec<Vec<memchr::memmem::Finder<'static>>>,
    re: std::sync::OnceLock<Option<regex::bytes::Regex>>,
}

impl LazyRegex {
    fn new(src: String, lits: Vec<Vec<Vec<u8>>>) -> LazyRegex {
        let lits = if lits.iter().any(|l| l.is_empty()) {
            Vec::new()
        } else {
            lits.iter().map(|a| a.iter().map(|l| memchr::memmem::Finder::new(l).into_owned()).collect()).collect()
        };
        LazyRegex { src, lits, re: std::sync::OnceLock::new() }
    }

    /// The regex for data `hay`, None if `hay` cannot match: none of the required literals is in
    /// it (checked on short data, where it is cheaper than the regex, and before the regex is
    /// built), or the regex does not build (`scour compile` checks that all do).
    fn get(&self, hay: &[u8]) -> Option<&regex::bytes::Regex> {
        let built = self.re.get();
        if (built.is_none() || hay.len() <= LITERAL_CHECK_MAX) && !self.lits.is_empty() && !self.lits.iter().any(|a| a.iter().all(|f| f.find(hay).is_some())) {
            return None;
        }
        built.map_or_else(|| self.build(), |re| re.as_ref())
    }

    fn build(&self) -> Option<&regex::bytes::Regex> {
        self.re.get_or_init(|| regex::bytes::RegexBuilder::new(&format!("(?s-u){}", self.src)).size_limit(4 << 20).dfa_size_limit(4 << 20).build().ok()).as_ref()
    }
}

/// Data up to this length is searched for the literals of a body rule before its regex.
const LITERAL_CHECK_MAX: usize = 64 << 10;

/// A body rule for a fixed offset or offset range.
struct OffsetRule {
    re: LazyRegex,
    off: usize,
    /// the match starts within off..=off+shift
    shift: usize,
    span: Option<usize>,
}

impl OffsetRule {
    fn is_match(&self, b: &[u8]) -> bool {
        let Some(hay) = b.get(self.off..) else { return false };
        if self.shift == 0 {
            // `re` is anchored at the start
            let hay = match self.span {
                Some(s) => &hay[..hay.len().min(s)],
                None => hay,
            };
            return self.re.get(hay).is_some_and(|re| re.is_match(hay));
        }
        let hay = match self.span {
            Some(s) => &hay[..hay.len().min(self.shift + s)],
            None => hay,
        };
        self.re.get(hay).is_some_and(|re| re.find(hay).is_some_and(|m| m.start() <= self.shift))
    }
}

struct ClassRules {
    class: TypeClass,
    at: Vec<OffsetRule>,
    anywhere: Option<LazyRegex>,
}

/// File type rules: those of the database (`.ftm`, kept by `scour compile` as `TypeRule` lines),
/// or scour's built-in ones.
pub struct FileTypes {
    magic: Vec<(usize, Vec<u8>, TypeClass)>,
    /// highest class first
    body: Vec<ClassRules>,
}

impl FileTypes {
    /// Rules from `TypeRule` lines (one per line); None if a line is not a valid rule.
    pub fn parse(text: &str) -> Option<FileTypes> {
        let mut magic = Vec::new();
        let mut at: Vec<(TypeClass, OffsetRule)> = Vec::new();
        let mut anywhere: Vec<(TypeClass, String, Vec<Vec<u8>>)> = Vec::new();
        for line in text.lines().filter(|l| !l.is_empty()) {
            let r = TypeRule::parse(line)?;
            if !r.body {
                let (off, bytes) = r.magic()?;
                magic.push((off, bytes, r.class));
                continue;
            }
            match r.body_regex()? {
                (re, _, None, lits) => anywhere.push((r.class, re, lits)),
                (re, span, Some((off, shift)), lits) => {
                    let re = LazyRegex::new(if shift == 0 { format!("\\A(?:{re})") } else { re }, vec![lits]);
                    at.push((r.class, OffsetRule { re, off, shift, span }));
                }
            }
        }
        let mut classes = Vec::new();
        for class in [TypeClass::Other, TypeClass::Mail, TypeClass::Embedded, TypeClass::Html, TypeClass::Low] {
            let alts: Vec<&str> = anywhere.iter().filter(|r| r.0 == class).map(|r| r.1.as_str()).collect();
            let lits = anywhere.iter().filter(|r| r.0 == class).map(|r| r.2.clone()).collect();
            let any = if alts.is_empty() { None } else { Some(LazyRegex::new(format!("(?:{})", alts.join("|")), lits)) };
            let mine: Vec<OffsetRule> = at.extract_if(.., |r| r.0 == class).map(|r| r.1).collect();
            if any.is_some() || !mine.is_empty() {
                classes.push(ClassRules { class, at: mine, anywhere: any });
            }
        }
        Some(FileTypes { magic, body: classes })
    }

    /// Whether all body rule regexes build (they are built when first needed).
    pub fn builds(&self) -> bool {
        self.body.iter().all(|c| c.at.iter().all(|r| r.re.build().is_some()) && c.anywhere.as_ref().is_none_or(|r| r.build().is_some()))
    }

    /// The rules used without a database `.ftm`: the mail and HTML markers ClamAV recognises
    /// without one (observed with clamscan and no database file type rules).
    pub fn builtin() -> &'static FileTypes {
        static BUILTIN: std::sync::OnceLock<FileTypes> = std::sync::OnceLock::new();
        BUILTIN.get_or_init(|| {
            let hex = |s: &[u8]| s.iter().map(|c| format!("{c:02x}")).collect::<String>();
            let mut lines = Vec::new();
            for m in ["From: ", "From ", "Received: ", "Return-Path: ", "To: ", "Subject: ", "Date: ", "Message-ID: "] {
                lines.push(format!("M:0:0:{}", hex(m.as_bytes())));
            }
            // archives, executables, RTF: never text or HTML, whatever they contain
            for (off, m) in [(0, &b"PK\x03\x04"[..]), (0, b"\x1f\x8b"), (0, b"BZh"), (0, b"Rar!"), (0, b"7z\xbc\xaf\x27\x1c"), (0, b"\xfd7zXZ\0"),
                (0, b"MSCF\0\0\0\0"), (257, b"ustar"), (0, b"MZ"), (0, b"{\\rt")]
            {
                lines.push(format!("O:0:{off}:{}", hex(m)));
            }
            for m in ["<html>", "<HTML>", "<Html>", "<head>", "<HEAD>", "<Head>"] {
                lines.push(format!("H:1:*:{}", hex(m.as_bytes())));
            }
            for m in ["<script", "<SCRIPT", "<Script", "<iframe", "<IFRAME", "<img", "<IMG", "<Img", "<object", "<OBJECT", "<Object", "<table", "<TABLE"] {
                lines.push(format!("H:1:*:{}(3e|20|09|0a|0b|0c|0d|2f)", hex(m.as_bytes())));
            }
            for a in ["<a ", "<A "] {
                lines.push(format!("H:1:*:{}*(68|48)(72|52)(4546|6566)", hex(a.as_bytes())));
            }
            lines.push(format!("H:1:0:{}", hex(b"<%@ LANGUAGE =")));
            let (from, mime, ctype) = ("0a(46|66)726f6d3a20", "(4d|6d)(49|69)(4d|6d)(45|65)2d(56|76)657273696f6e3a20", "0a(43|63)6f6e74656e742d(54|74)7970653a20");
            lines.push(format!("M:1:0,1024:{from}{{-1024}}0a{mime}"));
            lines.push(format!("M:1:0,1024:{from}{{-2048}}{ctype}"));
            lines.push(format!("M:1:0,2048:0a(52|72)656365697665643a20{{-2048}}{ctype}"));
            lines.push(format!("M:1:0:{mime}{{-1024}}{ctype}"));
            lines.push(format!("M:1:*:0a{mime}{{-1024}}{ctype}"));
            FileTypes::parse(&lines.join("\n")).expect("built-in file type rules")
        })
    }

    fn magic_class(&self, b: &[u8]) -> Option<TypeClass> {
        self.magic.iter().filter(|(off, m, _)| b.get(*off..off + m.len()) == Some(m.as_slice())).map(|r| r.2).max()
    }

    /// The highest class of the body rules matching in `b`: only HTML rules if `html_only`, not
    /// those of the classes for the first 1024 bytes only unless `window`.
    fn body_class(&self, b: &[u8], html_only: bool, window: bool) -> Option<TypeClass> {
        self.body
            .iter()
            .filter(|c| !html_only || c.class == TypeClass::Html)
            .filter(|c| window || !matches!(c.class, TypeClass::Low | TypeClass::Embedded))
            .find(|c| c.at.iter().any(|r| r.is_match(b)) || c.anywhere.as_ref().is_some_and(|r| r.get(b).is_some_and(|re| re.is_match(b))))
            .map(|c| c.class)
    }
}

/// Text normalisation as ClamAV applies it to text files before scanning them a second time
/// (observed with `sigtool --ascii-normalise` and matching signatures): ASCII is lowercased,
/// every run of whitespace (space, tab, CR, LF, VT, FF) becomes one space, other control bytes,
/// NUL and bytes >= 0x80 are dropped. UTF-16 text comes out as its ASCII characters, because the
/// zero and high bytes of each code unit are dropped the same way.
pub fn normalize_text(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    normalize_text_into(b, &mut out);
    out
}

pub(crate) fn normalize_text_into(b: &[u8], out: &mut Vec<u8>) {
    // what each byte becomes: 0 dropped, b' ' whitespace, else the lowercased byte
    const NORM: [u8; 256] = {
        let mut t = [0u8; 256];
        let mut c = 0x20;
        while c < 0x80 {
            t[c] = (c as u8).to_ascii_lowercase();
            c += 1;
        }
        let mut i = 0;
        while i < 6 {
            t[[b'\t', b'\n', 0x0b, 0x0c, b'\r', b' '][i] as usize] = b' ';
            i += 1;
        }
        t
    };
    out.clear();
    out.resize(b.len(), 0);
    let mut n = 0;
    // ClamAV normalises in blocks of 128 KiB: a whitespace run across a block start gives two spaces.
    for block in b.chunks(128 << 10) {
        let mut space = false;
        for &c in block {
            // n counts the bytes kept so far, at most the bytes read before c: n < b.len()
            let v = NORM[c as usize];
            let ws = v == b' ';
            out[n] = v;
            n += (v != 0 && !(ws && space)) as usize;
            space = if v == 0 { space } else { ws };
        }
    }
    out.truncate(n);
}

/// The two normalised forms of an HTML document that ClamAV scans instead of the raw file
/// (observed with `sigtool --html-normalise` and `clamscan --leave-temps`).
pub struct HtmlNorm {
    /// Comments and declarations removed, tags and text kept and normalised.
    pub nocomment: Vec<u8>,
    /// Text only: each tag, comment and character reference becomes a space.
    pub notags: Vec<u8>,
    /// The `<script>` elements as normalised script (empty without any).
    pub script: Vec<u8>,
}

pub fn normalize_html(b: &[u8]) -> HtmlNorm {
    // A run of bytes >= 0x80 at the very end of the input is missing from nocomment and notags.
    let end = b.len() - b.iter().rev().take_while(|&&c| c >= 0x80).count();
    let full = &b[..end];
    let drops = window_drops(full);
    let mut buf = if drops.is_empty() {
        std::borrow::Cow::Borrowed(full)
    } else {
        let mut v = Vec::with_capacity(full.len());
        let mut at = 0;
        for &(s, n) in &drops {
            v.extend_from_slice(&full[at..s]);
            at = s + n;
        }
        v.extend_from_slice(&full[at..]);
        std::borrow::Cow::Owned(v)
    };
    let mut enc = Vec::new();
    // ClamAV decodes an encoded script block in place: its output takes the place of the block in
    // the input, which is then read on as script content (a `</script>` in it ends the element)
    let (nocomment, scripts) = loop {
        match html_nocomment(&buf, &mut enc) {
            Ok(r) => break r,
            Err((p, decoded, after)) => {
                let mut nb = Vec::with_capacity(buf.len() + decoded.len());
                nb.extend_from_slice(&buf[..p]);
                nb.extend_from_slice(&decoded);
                nb.extend_from_slice(&buf[after..]);
                buf = std::borrow::Cow::Owned(nb);
            }
        }
    };
    // the script output keeps the high bytes at the end
    let tail = &b[end..];
    let b = &*buf;
    let mut sn = ScriptNorm::new();
    let mut element = |text: &[u8], at_eof: bool| {
        if at_eof && !tail.is_empty() {
            sn.element(&[text, tail].concat(), true);
        } else {
            sn.element(text, at_eof);
        }
    };
    for s in scripts {
        match s {
            // the script output keeps the whitespace `window_drops` removes
            Script::Raw(s, e) if !drops.is_empty() && enc.is_empty() => {
                let (s, e) = (undrop(&drops, s), undrop(&drops, e));
                let t = script_text_end(full, e);
                element(&full[s..t], e == full.len() || t == full.len());
            }
            Script::Raw(s, e) => {
                let t = script_text_end(b, e);
                element(&b[s..t], e == b.len() || t == b.len());
            }
            Script::Decoded(text, at_eof) => element(&text, at_eof),
        }
    }
    HtmlNorm { nocomment, notags: html_notags(b, &enc), script: sn.out }
}

/// Whitespace ClamAV loses from `nocomment` and `notags` (not from the script output) as
/// `(position, length)`: it reads HTML in windows of 8191 bytes. When the byte after a window is
/// whitespace, the whitespace run starting there is lost and the next window starts at it;
/// otherwise the next window starts after the window's last whitespace byte (or after the window
/// when it has none).
fn window_drops(b: &[u8]) -> Vec<(usize, usize)> {
    const WINDOW: usize = 8191;
    let mut drops = Vec::new();
    let mut pos = 0;
    while pos + WINDOW < b.len() {
        let end = pos + WINDOW;
        if html_ws(b[end]) {
            // (a run longer than a window is lost once)
            if drops.last().is_none_or(|&(s, n): &(usize, usize)| s + n <= end) {
                drops.push((end, b[end..].iter().take_while(|&&c| html_ws(c)).count()));
            }
            pos = end;
        } else {
            pos = b[pos..end].iter().rposition(|&c| html_ws(c)).map_or(end, |w| pos + w + 1);
        }
    }
    drops
}

/// Position in the input for position `p` of the input without the `window_drops`.
fn undrop(drops: &[(usize, usize)], p: usize) -> usize {
    let mut q = p;
    for &(s, n) in drops {
        if s > q {
            break;
        }
        q += n;
    }
    q
}

/// End of a script element's text for the script output, which takes in its end tag at `e`:
/// `</script`, and if `>` follows, that and the whitespace after it.
fn script_text_end(b: &[u8], e: usize) -> usize {
    let e = (e + 8).min(b.len());
    if b.get(e) == Some(&b'>') {
        e + 1 + b[e + 1..].iter().take_while(|&&c| html_ws(c)).count()
    } else {
        e
    }
}

fn html_ws(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

/// Elements whose content ClamAV treats as script: whitespace removed, kept out of `notags`.
fn script_end(name: &[u8]) -> Option<&'static [u8]> {
    if name.eq_ignore_ascii_case(b"script") {
        Some(b"script")
    } else if name.eq_ignore_ascii_case(b"style") {
        Some(b"style")
    } else {
        None
    }
}

/// Named character references ClamAV decodes (case-sensitive, `;` required except at the end of
/// the input), found by feeding it every HTML5 name. Some map to older code points than HTML5.
static HTML_ENTITIES: &[(&[u8], u16)] = &[
    (b"AElig", 0xc6), (b"Aacute", 0xc1), (b"Acirc", 0xc2), (b"Acy", 0x410), (b"Agrave", 0xc0),
    (b"Alpha", 0x391), (b"Aring", 0xc5), (b"Atilde", 0xc3), (b"Auml", 0xc4), (b"Barwed", 0x2306),
    (b"Bcy", 0x411), (b"Beta", 0x392), (b"CHcy", 0x427), (b"Cap", 0x22d2), (b"Ccedil", 0xc7), (b"Chi", 0x3a7),
    (b"Cup", 0x22d3), (b"DJcy", 0x402), (b"DScy", 0x405), (b"DZcy", 0x40f), (b"Dagger", 0x2021),
    (b"Dcy", 0x414), (b"Delta", 0x394), (b"Dot", 0xa8), (b"DotDot", 0x20dc), (b"ETH", 0xd0),
    (b"Eacute", 0xc9), (b"Ecirc", 0xca), (b"Ecy", 0x42d), (b"Egrave", 0xc8), (b"Epsilon", 0x395),
    (b"Eta", 0x397), (b"Euml", 0xcb), (b"Fcy", 0x424), (b"GJcy", 0x403), (b"Gamma", 0x393), (b"Gcy", 0x413),
    (b"Gg", 0x22d9), (b"Gt", 0x226b), (b"HARDcy", 0x42a), (b"IEcy", 0x415), (b"IOcy", 0x401),
    (b"Iacute", 0xcd), (b"Icirc", 0xce), (b"Icy", 0x418), (b"Igrave", 0xcc), (b"Iota", 0x399),
    (b"Iukcy", 0x406), (b"Iuml", 0xcf), (b"Jcy", 0x419), (b"Jsercy", 0x408), (b"Jukcy", 0x404),
    (b"KHcy", 0x425), (b"KJcy", 0x40c), (b"Kappa", 0x39a), (b"Kcy", 0x41a), (b"LJcy", 0x409),
    (b"Lambda", 0x39b), (b"Lcy", 0x41b), (b"Ll", 0x22d8), (b"Lt", 0x226a), (b"Mcy", 0x41c), (b"Mu", 0x39c),
    (b"NJcy", 0x40a), (b"Ncy", 0x41d), (b"Ntilde", 0xd1), (b"Nu", 0x39d), (b"OElig", 0x152),
    (b"Oacute", 0xd3), (b"Ocirc", 0xd4), (b"Ocy", 0x41e), (b"Ograve", 0xd2), (b"Omega", 0x3a9),
    (b"Omicron", 0x39f), (b"Oslash", 0xd8), (b"Otilde", 0xd5), (b"Ouml", 0xd6), (b"Pcy", 0x41f),
    (b"Phi", 0x3a6), (b"Pi", 0x3a0), (b"Prime", 0x2033), (b"Psi", 0x3a8), (b"Rcy", 0x420), (b"Rho", 0x3a1),
    (b"SHCHcy", 0x429), (b"SHcy", 0x428), (b"SOFTcy", 0x42c), (b"Scaron", 0x160), (b"Scy", 0x421),
    (b"Sigma", 0x3a3), (b"Sub", 0x22d0), (b"Sup", 0x22d1), (b"THORN", 0xde), (b"TSHcy", 0x40b),
    (b"TScy", 0x426), (b"Tau", 0x3a4), (b"Tcy", 0x422), (b"Theta", 0x398), (b"Uacute", 0xda),
    (b"Ubrcy", 0x40e), (b"Ucirc", 0xdb), (b"Ucy", 0x423), (b"Ugrave", 0xd9), (b"Upsi", 0x3d2),
    (b"Upsilon", 0x3a5), (b"Uuml", 0xdc), (b"Vcy", 0x412), (b"Vdash", 0x22a9), (b"Verbar", 0x2016),
    (b"Vvdash", 0x22aa), (b"Xi", 0x39e), (b"YAcy", 0x42f), (b"YIcy", 0x407), (b"YUcy", 0x42e),
    (b"Yacute", 0xdd), (b"Ycy", 0x42b), (b"Yuml", 0x178), (b"ZHcy", 0x416), (b"Zcy", 0x417), (b"Zeta", 0x396),
    (b"aacute", 0xe1), (b"acirc", 0xe2), (b"acute", 0xb4), (b"acy", 0x430), (b"aelig", 0xe6),
    (b"agrave", 0xe0), (b"alefsym", 0x2135), (b"aleph", 0x2135), (b"alpha", 0x3b1), (b"amalg", 0x2a3f),
    (b"amp", 0x26), (b"and", 0x2227), (b"ang", 0x2220), (b"angmsd", 0x2221), (b"angsph", 0x2222),
    (b"angst", 0x212b), (b"ap", 0x2248), (b"ape", 0x224a), (b"apos", 0x27), (b"aring", 0xe5), (b"ast", 0x2a),
    (b"asymp", 0x2248), (b"atilde", 0xe3), (b"auml", 0xe4), (b"barwed", 0x2305), (b"bcong", 0x224c),
    (b"bcy", 0x431), (b"bdquo", 0x201e), (b"becaus", 0x2235), (b"bepsi", 0x3f6), (b"bernou", 0x212c),
    (b"beta", 0x3b2), (b"beth", 0x2136), (b"blank", 0x2423), (b"blk12", 0x2592), (b"blk14", 0x2591),
    (b"blk34", 0x2593), (b"block", 0x2588), (b"bottom", 0x22a5), (b"bowtie", 0x22c8), (b"boxDL", 0x2557),
    (b"boxDR", 0x2554), (b"boxDl", 0x2556), (b"boxDr", 0x2553), (b"boxH", 0x2550), (b"boxHD", 0x2566),
    (b"boxHU", 0x2569), (b"boxHd", 0x2564), (b"boxHu", 0x2567), (b"boxUL", 0x255d), (b"boxUR", 0x255a),
    (b"boxUl", 0x255c), (b"boxUr", 0x2559), (b"boxV", 0x2551), (b"boxVH", 0x256c), (b"boxVL", 0x2563),
    (b"boxVR", 0x2560), (b"boxVh", 0x256b), (b"boxVl", 0x2562), (b"boxVr", 0x255f), (b"boxdL", 0x2555),
    (b"boxdR", 0x2552), (b"boxdl", 0x2510), (b"boxdr", 0x250c), (b"boxh", 0x2500), (b"boxhD", 0x2565),
    (b"boxhU", 0x2568), (b"boxhd", 0x252c), (b"boxhu", 0x2534), (b"boxuL", 0x255b), (b"boxuR", 0x2558),
    (b"boxul", 0x2518), (b"boxur", 0x2514), (b"boxv", 0x2502), (b"boxvH", 0x256a), (b"boxvL", 0x2561),
    (b"boxvR", 0x255e), (b"boxvh", 0x253c), (b"boxvl", 0x2524), (b"boxvr", 0x251c), (b"bprime", 0x2035),
    (b"breve", 0x2d8), (b"brvbar", 0xa6), (b"bsim", 0x223d), (b"bsime", 0x22cd), (b"bsol", 0x5c),
    (b"bull", 0x2022), (b"bump", 0x224e), (b"bumpe", 0x224f), (b"cap", 0x2229), (b"caret", 0x2041),
    (b"caron", 0x2c7), (b"ccedil", 0xe7), (b"cedil", 0xb8), (b"cent", 0xa2), (b"chcy", 0x447),
    (b"check", 0x2713), (b"chi", 0x3c7), (b"cir", 0x25cb), (b"circ", 0x2c6), (b"cire", 0x2257),
    (b"clubs", 0x2663), (b"colon", 0x3a), (b"colone", 0x2254), (b"comma", 0x2c), (b"commat", 0x40),
    (b"comp", 0x2201), (b"compfn", 0x2218), (b"cong", 0x2245), (b"conint", 0x222e), (b"coprod", 0x2210),
    (b"copy", 0xa9), (b"copysr", 0x2117), (b"crarr", 0x21b5), (b"cross", 0x2717), (b"cuepr", 0x22de),
    (b"cuesc", 0x22df), (b"cup", 0x222a), (b"curren", 0xa4), (b"cuvee", 0x22ce), (b"cuwed", 0x22cf),
    (b"dArr", 0x21d3), (b"dagger", 0x2020), (b"daleth", 0x2138), (b"darr", 0x2193), (b"dash", 0x2010),
    (b"dashv", 0x22a3), (b"dblac", 0x2dd), (b"dcy", 0x434), (b"deg", 0xb0), (b"delta", 0x3b4),
    (b"diam", 0x22c4), (b"diams", 0x2666), (b"die", 0xa8), (b"divide", 0xf7), (b"divonx", 0x22c7),
    (b"djcy", 0x452), (b"dlcorn", 0x231e), (b"dlcrop", 0x230d), (b"dollar", 0x24), (b"dot", 0x2d9),
    (b"drcorn", 0x231f), (b"drcrop", 0x230c), (b"dscy", 0x455), (b"dtri", 0x25bf), (b"dtrif", 0x25be),
    (b"dzcy", 0x45f), (b"eDot", 0x2251), (b"eacute", 0xe9), (b"ecir", 0x2256), (b"ecirc", 0xea),
    (b"ecolon", 0x2255), (b"ecy", 0x44d), (b"efDot", 0x2252), (b"egrave", 0xe8), (b"egs", 0x2a96),
    (b"ell", 0x2113), (b"els", 0x2a95), (b"empty", 0x2205), (b"emsp", 0x2003), (b"emsp13", 0x2004),
    (b"emsp14", 0x2005), (b"ensp", 0x2002), (b"epsi", 0x3f5), (b"epsilon", 0x3b5), (b"epsiv", 0x3b5),
    (b"equals", 0x3d), (b"equiv", 0x2261), (b"erDot", 0x2253), (b"esdot", 0x2250), (b"eta", 0x3b7),
    (b"eth", 0xf0), (b"euml", 0xeb), (b"euro", 0x20ac), (b"excl", 0x21), (b"exist", 0x2203), (b"fcy", 0x444),
    (b"female", 0x2640), (b"ffilig", 0xfb03), (b"fflig", 0xfb00), (b"ffllig", 0xfb04), (b"filig", 0xfb01),
    (b"flat", 0x266d), (b"fllig", 0xfb02), (b"fnof", 0x192), (b"forall", 0x2200), (b"fork", 0x22d4),
    (b"frac12", 0xbd), (b"frac13", 0x2153), (b"frac14", 0xbc), (b"frac15", 0x2155), (b"frac16", 0x2159),
    (b"frac18", 0x215b), (b"frac23", 0x2154), (b"frac25", 0x2156), (b"frac34", 0xbe), (b"frac35", 0x2157),
    (b"frac38", 0x215c), (b"frac45", 0x2158), (b"frac56", 0x215a), (b"frac58", 0x215d), (b"frac78", 0x215e),
    (b"frasl", 0x2044), (b"frown", 0x2322), (b"gE", 0x2267), (b"gEl", 0x2a8c), (b"gamma", 0x3b3),
    (b"gammad", 0x3dd), (b"gap", 0x2a86), (b"gcy", 0x433), (b"ge", 0x2265), (b"gel", 0x22db),
    (b"ges", 0x2a7e), (b"gimel", 0x2137), (b"gjcy", 0x453), (b"gl", 0x2277), (b"grave", 0x60),
    (b"gsim", 0x2273), (b"gt", 0x3e), (b"hArr", 0x21d4), (b"hairsp", 0x200a), (b"half", 0xbd),
    (b"hamilt", 0x210b), (b"hardcy", 0x44a), (b"harr", 0x2194), (b"hearts", 0x2665), (b"hellip", 0x2026),
    (b"horbar", 0x2015), (b"hybull", 0x2043), (b"hyphen", 0x2010), (b"iacute", 0xed), (b"icirc", 0xee),
    (b"icy", 0x438), (b"iecy", 0x435), (b"iexcl", 0xa1), (b"iff", 0x21d4), (b"igrave", 0xec),
    (b"image", 0x2111), (b"incare", 0x2105), (b"infin", 0x221e), (b"inodot", 0x131), (b"int", 0x222b),
    (b"intcal", 0x22ba), (b"iocy", 0x451), (b"iota", 0x3b9), (b"iquest", 0xbf), (b"isin", 0x2208),
    (b"iukcy", 0x456), (b"iuml", 0xef), (b"jcy", 0x439), (b"jsercy", 0x458), (b"jukcy", 0x454),
    (b"kappa", 0x3ba), (b"kappav", 0x3f0), (b"kcy", 0x43a), (b"khcy", 0x445), (b"kjcy", 0x45c),
    (b"lArr", 0x21d0), (b"lE", 0x2266), (b"lEg", 0x2a8b), (b"lagran", 0x2112), (b"lambda", 0x3bb),
    (b"lang", 0x2329), (b"lap", 0x2a85), (b"laquo", 0xab), (b"larr", 0x2190), (b"lceil", 0x2308),
    (b"lcub", 0x7b), (b"lcy", 0x43b), (b"ldquo", 0x201c), (b"ldquor", 0x201e), (b"le", 0x2264),
    (b"leg", 0x22da), (b"les", 0x2a7d), (b"lfloor", 0x230a), (b"lg", 0x2276), (b"lhblk", 0x2584),
    (b"ljcy", 0x459), (b"lowast", 0x2217), (b"lowbar", 0x5f), (b"loz", 0x25ca), (b"lozf", 0x29eb),
    (b"lpar", 0x28), (b"lrm", 0x200e), (b"lsaquo", 0x2039), (b"lsim", 0x2272), (b"lsqb", 0x5b),
    (b"lsquo", 0x2018), (b"lsquor", 0x201a), (b"lt", 0x3c), (b"lthree", 0x22cb), (b"ltimes", 0x22c9),
    (b"ltri", 0x25c3), (b"ltrie", 0x22b4), (b"ltrif", 0x25c2), (b"macr", 0xaf), (b"male", 0x2642),
    (b"malt", 0x2720), (b"marker", 0x25ae), (b"mcy", 0x43c), (b"mdash", 0x2014), (b"micro", 0xb5),
    (b"mid", 0x2223), (b"middot", 0xb7), (b"minus", 0x2212), (b"minusb", 0x229f), (b"mldr", 0x2026),
    (b"mnplus", 0x2213), (b"models", 0x22a7), (b"mu", 0x3bc), (b"nabla", 0x2207), (b"natur", 0x266e),
    (b"nbsp", 0xa0), (b"ncy", 0x43d), (b"ndash", 0x2013), (b"ne", 0x2260), (b"nexist", 0x2204),
    (b"ni", 0x220b), (b"njcy", 0x45a), (b"nldr", 0x2025), (b"not", 0xac), (b"notin", 0x2209),
    (b"nsub", 0x2284), (b"ntilde", 0xf1), (b"nu", 0x3bd), (b"num", 0x23), (b"numero", 0x2116),
    (b"numsp", 0x2007), (b"oS", 0x24c8), (b"oacute", 0xf3), (b"oast", 0x229b), (b"ocir", 0x229a),
    (b"ocirc", 0xf4), (b"ocy", 0x43e), (b"odash", 0x229d), (b"odot", 0x2299), (b"oelig", 0x153),
    (b"ogon", 0x2db), (b"ograve", 0xf2), (b"ohm", 0x2126), (b"oline", 0x203e), (b"omega", 0x3c9),
    (b"omicron", 0x3bf), (b"ominus", 0x2296), (b"oplus", 0x2295), (b"or", 0x2228), (b"order", 0x2134),
    (b"ordf", 0xaa), (b"ordm", 0xba), (b"oslash", 0xf8), (b"osol", 0x2298), (b"otilde", 0xf5),
    (b"otimes", 0x2297), (b"ouml", 0xf6), (b"par", 0x2225), (b"para", 0xb6), (b"part", 0x2202),
    (b"pcy", 0x43f), (b"percnt", 0x25), (b"period", 0x2e), (b"permil", 0x2030), (b"perp", 0x22a5),
    (b"phi", 0x3c6), (b"phiv", 0x3c6), (b"phmmat", 0x2133), (b"phone", 0x260e), (b"pi", 0x3c0),
    (b"piv", 0x3d6), (b"planck", 0x210f), (b"plus", 0x2b), (b"plusb", 0x229e), (b"plusdo", 0x2214),
    (b"plusmn", 0xb1), (b"pound", 0xa3), (b"pr", 0x227a), (b"prap", 0x2ab7), (b"pre", 0x2aaf),
    (b"prime", 0x2032), (b"prod", 0x220f), (b"prop", 0x221d), (b"prsim", 0x227e), (b"psi", 0x3c8),
    (b"puncsp", 0x2008), (b"quest", 0x3f), (b"quot", 0x22), (b"rArr", 0x21d2), (b"radic", 0x221a),
    (b"rang", 0x232a), (b"raquo", 0xbb), (b"rarr", 0x2192), (b"rceil", 0x2309), (b"rcub", 0x7d),
    (b"rcy", 0x440), (b"rdquo", 0x201d), (b"rdquor", 0x201d), (b"real", 0x211c), (b"rect", 0x25ad),
    (b"reg", 0xae), (b"rfloor", 0x230b), (b"rho", 0x3c1), (b"rhov", 0x3f1), (b"ring", 0x2da),
    (b"rlm", 0x200f), (b"rpar", 0x29), (b"rpargt", 0x2994), (b"rsaquo", 0x203a), (b"rsqb", 0x5d),
    (b"rsquo", 0x2019), (b"rsquor", 0x2019), (b"rthree", 0x22cc), (b"rtimes", 0x22ca), (b"rtri", 0x25b9),
    (b"rtrie", 0x22b5), (b"rtrif", 0x25b8), (b"rx", 0x211e), (b"sbquo", 0x201a), (b"sc", 0x227b),
    (b"scap", 0x2ab8), (b"scaron", 0x161), (b"sccue", 0x227d), (b"sce", 0x2ab0), (b"scsim", 0x227f),
    (b"scy", 0x441), (b"sdot", 0x22c5), (b"sdotb", 0x22a1), (b"sect", 0xa7), (b"semi", 0x3b),
    (b"setmn", 0x2216), (b"sext", 0x2736), (b"sfrown", 0x2322), (b"sharp", 0x266f), (b"shchcy", 0x449),
    (b"shcy", 0x448), (b"shy", 0xad), (b"sigma", 0x3c3), (b"sigmaf", 0x3c2), (b"sigmav", 0x3c2),
    (b"sim", 0x223c), (b"sime", 0x2243), (b"smid", 0x2223), (b"smile", 0x2323), (b"softcy", 0x44c),
    (b"sol", 0x2f), (b"spades", 0x2660), (b"spar", 0x2225), (b"sqcap", 0x2293), (b"sqcup", 0x2294),
    (b"sqsub", 0x228f), (b"sqsube", 0x2291), (b"sqsup", 0x2290), (b"sqsupe", 0x2292), (b"squ", 0x25a1),
    (b"square", 0x25a1), (b"squf", 0x25aa), (b"ssetmn", 0x2216), (b"ssmile", 0x2323), (b"sstarf", 0x22c6),
    (b"star", 0x2606), (b"starf", 0x2605), (b"sub", 0x2282), (b"subE", 0x2ac5), (b"sube", 0x2286),
    (b"sum", 0x2211), (b"sung", 0x266a), (b"sup", 0x2283), (b"sup1", 0xb9), (b"sup2", 0xb2), (b"sup3", 0xb3),
    (b"supE", 0x2ac6), (b"supe", 0x2287), (b"szlig", 0xdf), (b"target", 0x2316), (b"tau", 0x3c4),
    (b"tcy", 0x442), (b"tdot", 0x20db), (b"telrec", 0x2315), (b"there4", 0x2234), (b"theta", 0x3b8),
    (b"thetasym", 0x3d1), (b"thetav", 0x3d1), (b"thinsp", 0x2009), (b"thkap", 0x2248), (b"thksim", 0x223c),
    (b"thorn", 0xfe), (b"tilde", 0x2dc), (b"times", 0xd7), (b"timesb", 0x22a0), (b"top", 0x22a4),
    (b"tprime", 0x2034), (b"trade", 0x2122), (b"trie", 0x225c), (b"tscy", 0x446), (b"tshcy", 0x45b),
    (b"twixt", 0x226c), (b"uArr", 0x21d1), (b"uacute", 0xfa), (b"uarr", 0x2191), (b"ubrcy", 0x45e),
    (b"ucirc", 0xfb), (b"ucy", 0x443), (b"ugrave", 0xf9), (b"uhblk", 0x2580), (b"ulcorn", 0x231c),
    (b"ulcrop", 0x230f), (b"uml", 0xa8), (b"uplus", 0x228e), (b"upsi", 0x3c5), (b"upsih", 0x3d2),
    (b"upsilon", 0x3c5), (b"urcorn", 0x231d), (b"urcrop", 0x230e), (b"utri", 0x25b5), (b"utrif", 0x25b4),
    (b"uuml", 0xfc), (b"vDash", 0x22a8), (b"vcy", 0x432), (b"vdash", 0x22a2), (b"veebar", 0x22bb),
    (b"vellip", 0x22ee), (b"verbar", 0x7c), (b"vltri", 0x22b2), (b"vprop", 0x221d), (b"vrtri", 0x22b3),
    (b"wedgeq", 0x2259), (b"weierp", 0x2118), (b"wreath", 0x2240), (b"xcirc", 0x25ef), (b"xdtri", 0x25bd),
    (b"xi", 0x3be), (b"xutri", 0x25b3), (b"yacute", 0xfd), (b"yacy", 0x44f), (b"ycy", 0x44b), (b"yen", 0xa5),
    (b"yicy", 0x457), (b"yucy", 0x44e), (b"yuml", 0xff), (b"zcy", 0x437), (b"zeta", 0x3b6), (b"zhcy", 0x436),
    (b"zwj", 0x200d), (b"zwnj", 0x200c),
];

/// A character reference at `b[i]` (`&`): `(bytes consumed, value, ended by ';')`. `value` is
/// `None` when nothing is output (a numeric reference cut off by the end of the input, or one
/// whose value wraps to 0 past U+FFFF). Not a reference: `None`.
fn html_entity(b: &[u8], i: usize) -> Option<(usize, Option<u32>, bool)> {
    let rest = &b[i + 1..];
    if rest.first() == Some(&b'#') {
        let hex = matches!(rest.get(1), Some(b'x' | b'X'));
        let start = if hex { 2 } else { 1 };
        let mut j = start;
        let mut v: u32 = 0;
        while let Some(&c) = rest.get(j) {
            let d = if hex { (c as char).to_digit(16) } else { (c as char).to_digit(10) };
            let Some(d) = d else { break };
            v = v.wrapping_mul(if hex { 16 } else { 10 }).wrapping_add(d);
            j += 1;
        }
        let v = if v > 0xffff { Some(v & 0xffff).filter(|&v| v != 0) } else { Some(v) };
        return Some(match rest.get(j) {
            Some(b';') => (j + 2, v, true),
            Some(_) => (j + 1, v, false),
            None => (rest.len() + 1, None, false),
        });
    }
    let n = rest.iter().take(9).take_while(|c| c.is_ascii_alphanumeric()).count();
    let term = rest.get(n);
    if n == 0 || n > 8 || !matches!(term, Some(b';') | None) {
        return None;
    }
    let k = HTML_ENTITIES.binary_search_by(|e| e.0.cmp(&rest[..n])).ok()?;
    Some((n + 1 + term.is_some() as usize, Some(HTML_ENTITIES[k].1 as u32), true))
}

/// Output form of a decoded character reference: one byte below U+00FF (ASCII lowercased when the
/// reference ended with `;`), else `&#xhhhh;`.
fn push_entity(out: &mut Vec<u8>, v: u32, lower: bool) {
    if v < 0xff {
        let c = v as u8;
        out.push(if lower { c.to_ascii_lowercase() } else { c });
    } else {
        out.extend_from_slice(format!("&#x{v:04x};").as_bytes());
    }
}

/// `nocomment`: whitespace runs become one space, dropped at the start, after a tag or comment and
/// at the end;
/// CR and NUL are dropped; text and tags are lowercased; character references are decoded;
/// comments and `<!...>` declarations (up to the first `>`) disappear without a trace; tags are
/// rewritten with single spaces between attributes, none around `=` or before `>`, and quoted
/// values in double quotes; script and style content loses all whitespace.
/// Also returns the text of the `<script>` elements. At the first block of an encoded script
/// element not in `enc` yet, it records the element and returns the block's position, decoded
/// text and end instead, for the caller to put the text in its place and start again.
#[allow(clippy::type_complexity)]
fn html_nocomment(b: &[u8], enc: &mut Vec<Encoded>) -> Result<(Vec<u8>, Vec<Script>), (usize, Vec<u8>, usize)> {
    let mut out = Vec::with_capacity(b.len());
    let mut scripts = Vec::new();
    let mut pending = Vec::new();
    let mut quotes = QuoteIndex::default();
    let mut pending_ws = false;
    let mut after_tag = true;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        match c {
            b' ' | b'\t' | b'\n' | 0x0b | 0x0c => {
                pending_ws |= !after_tag;
                i += 1;
            }
            b'\r' | 0 => i += 1,
            b'<' if b.get(i + 1) == Some(&b'!') => {
                // whitespace before it is kept, whitespace after it dropped
                i = memchr::memchr(b'>', &b[i..]).map_or(b.len(), |p| i + p + 1);
                after_tag = true;
            }
            b'<' => {
                if pending_ws {
                    out.push(b' ');
                }
                let tag = out.len();
                let (next, script) = html_tag(b, i, &mut quotes, Some(&mut out));
                i = next;
                if let Some(name) = script {
                    let mut encoded = None;
                    if let Some(again) = (name == b"script").then(|| encoded_script_tag(&out[tag..])).flatten() {
                        out.extend_from_slice(&again);
                        let k = match enc.iter().position(|e| e.start == i) {
                            Some(k) => k,
                            None => {
                                let p = memchr::memmem::find(&b[i..], b"#@~^").map_or(b.len(), |p| i + p);
                                let mut e = Encoded { start: i, verbatim_end: p, field: None, pending: Vec::new(), dangling: false };
                                if p < b.len() && enc.len() < MAX_ENCODED {
                                    let blk = crate::screnc::decode(b, p + 4);
                                    e.field = Some(blk.field);
                                    e.pending = blk.pending;
                                    e.dangling = blk.dangling;
                                    enc.push(e);
                                    return Err((p, blk.decoded, blk.end));
                                }
                                enc.push(e);
                                enc.len() - 1
                            }
                        };
                        let e = &enc[k];
                        nocomment_verbatim(&b[i..e.verbatim_end], &mut out);
                        nocomment_verbatim(&e.pending, &mut pending);
                        encoded = Some(e);
                    }
                    let from = encoded.map_or(i, |e| e.verbatim_end);
                    let end = script_content_end(b, from, name);
                    nocomment_script(&b[from..end], &mut out);
                    if name == b"script" {
                        scripts.push(match encoded {
                            None => Script::Raw(i, end),
                            Some(e) => {
                                let te = script_text_end(b, end);
                                let mut text = b[i..e.verbatim_end].to_vec();
                                if let Some(f) = &e.field {
                                    // the block's marker and length field as a line comment
                                    text.extend_from_slice(b"//~^");
                                    text.extend_from_slice(f);
                                    if f.len() == 8 {
                                        let last = text.len() - 1;
                                        text[last] = b'\n';
                                    }
                                }
                                text.extend_from_slice(&b[e.verbatim_end.min(te)..te]);
                                if e.dangling && te == b.len() {
                                    text.push(b'@');
                                }
                                Script::Decoded(text, end == b.len() || te == b.len())
                            }
                        });
                    }
                    i = end;
                }
                pending_ws = false;
                after_tag = true;
            }
            _ => {
                if pending_ws {
                    out.push(b' ');
                    pending_ws = false;
                }
                after_tag = false;
                i += push_char(b, i, &mut out, c.to_ascii_lowercase());
            }
        }
    }
    out.extend_from_slice(&pending);
    Ok((out, scripts))
}

/// Writes `b[i]` (as `c`) or the character reference starting there; returns the bytes consumed.
fn push_char(b: &[u8], i: usize, out: &mut Vec<u8>, c: u8) -> usize {
    if c == b'&' {
        if i + 1 == b.len() {
            return 1;
        }
        if let Some((n, v, lower)) = html_entity(b, i) {
            if let Some(v) = v {
                push_entity(out, v, lower);
            }
            return n;
        }
    }
    out.push(c);
    1
}

/// Position of the next `"` and `'` at or after a position that only grows, so that looking for
/// closing quotes stays linear.
#[derive(Default)]
struct QuoteIndex {
    next: [Option<usize>; 2],
}

impl QuoteIndex {
    fn has_close(&mut self, b: &[u8], q: u8, from: usize) -> bool {
        let k = (q == b'\'') as usize;
        match self.next[k] {
            Some(p) if p >= from => p < b.len(),
            Some(p) if p == b.len() => false,
            _ => {
                let p = memchr::memchr(q, &b[from.min(b.len())..]).map_or(b.len(), |p| from + p);
                self.next[k] = Some(p);
                p < b.len()
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum TagState {
    Name,
    Between,
    AfterQuoted,
    Attr,
    Value,
    Unquoted,
}

/// One tag starting at `b[i]` (`<`), written normalised to `out` when given (`nocomment`) or only
/// read (`notags`). Attributes are separated by one space, `=` stands without spaces, a value is
/// quoted (in double quotes) only if it starts with a quote that is closed later, a value starting
/// with `data:` is cut to `data`; `'` becomes `"` in values. `notags` closes a quoted value also
/// at `</`. Returns the position after the tag and, for an opening script or style tag, the name
/// of the end tag its content runs to.
fn html_tag(b: &[u8], i: usize, quotes: &mut QuoteIndex, mut out: Option<&mut Vec<u8>>) -> (usize, Option<&'static [u8]>) {
    let mut name: Vec<u8> = Vec::new();
    fn put(out: &mut Option<&mut Vec<u8>>, c: u8) {
        if let Some(o) = out.as_deref_mut() {
            o.push(c);
        }
    }
    put(&mut out, b'<');
    let mut st = TagState::Name;
    let mut pending = false;
    let mut j = i + 1;
    while j < b.len() {
        let c = b[j];
        if c == 0 {
            j += 1;
            continue;
        }
        if html_ws(c) {
            match st {
                TagState::Name if name.is_empty() => {}
                TagState::Value => {}
                _ => {
                    st = if st == TagState::AfterQuoted { st } else { TagState::Between };
                    pending = true;
                }
            }
            j += 1;
            continue;
        }
        match c {
            b'>' => {
                put(&mut out, b'>');
                return (j + 1, script_end(&name));
            }
            b'=' if !matches!(st, TagState::Value | TagState::Unquoted) => {
                put(&mut out, b'=');
                st = TagState::Value;
                pending = false;
                j += 1;
                continue;
            }
            b'"' | b'\'' if st == TagState::Value => {
                let close = if out.is_some() {
                    quotes.has_close(b, c, j + 1).then(|| memchr::memchr(c, &b[j + 1..]).map_or(b.len(), |p| j + 1 + p))
                } else {
                    // notags: up to the closing quote or `</`
                    let e = memchr::memchr(c, &b[j + 1..]).map_or(b.len(), |p| j + 1 + p);
                    Some(memchr::memmem::find(&b[j + 1..e], b"</").map_or(e, |p| j + 1 + p))
                };
                if let Some(e) = close {
                    put(&mut out, b'"');
                    let v = &b[j + 1..e];
                    if v.starts_with(b"data:") {
                        for &x in b"data" {
                            put(&mut out, x);
                        }
                    } else if let Some(o) = out.as_deref_mut() {
                        nocomment_value(v, o);
                    }
                    if b.get(e) == Some(&c) {
                        put(&mut out, b'"');
                        j = e + 1;
                    } else {
                        j = e;
                    }
                    // the next attribute gets a space only after a value without whitespace
                    st = if v.iter().any(|&x| html_ws(x)) { TagState::Between } else { TagState::AfterQuoted };
                    pending = false;
                    continue;
                }
            }
            _ => {}
        }
        let lower = c.to_ascii_lowercase();
        match st {
            TagState::Name => name.push(lower),
            TagState::Between | TagState::AfterQuoted => {
                if pending || st == TagState::AfterQuoted {
                    put(&mut out, b' ');
                }
                st = TagState::Attr;
            }
            TagState::Attr => {}
            TagState::Value | TagState::Unquoted => {
                if st == TagState::Value && b[j..].starts_with(b"data:") {
                    for &x in b"data" {
                        put(&mut out, x);
                    }
                    while j < b.len() && !html_ws(b[j]) && b[j] != b'>' {
                        j += 1;
                    }
                    st = TagState::Unquoted;
                    continue;
                }
                st = TagState::Unquoted;
            }
        }
        pending = false;
        let c = if lower == b'\'' && matches!(st, TagState::Unquoted) { b'"' } else { lower };
        match out.as_deref_mut() {
            Some(o) => j += push_char(b, j, o, c),
            None => j += 1,
        }
    }
    (j, None)
}

/// A quoted attribute value for `nocomment`: CR dropped, other whitespace dropped when it follows
/// whitespace (also a decoded one, except CR), else written as itself (LF as a space) until a space
/// has been written, and as a space after that; `'` as `"`, character references decoded,
/// lowercased.
fn nocomment_value(v: &[u8], out: &mut Vec<u8>) {
    let mut spaced = false;
    let mut j = 0;
    while j < v.len() {
        let c = v[j];
        if html_ws(c) {
            if c != b'\r' && !out.last().is_some_and(|&l| l != b'\r' && html_ws(l)) {
                let w = if spaced || c == b'\n' { b' ' } else { c };
                spaced |= w == b' ';
                out.push(w);
            }
            j += 1;
        } else if c == 0 {
            j += 1;
        } else {
            j += push_char(v, j, out, if c == b'\'' { b'"' } else { c.to_ascii_lowercase() });
        }
    }
}

/// End of script or style content starting at `b[i]`: the end tag `</name` (any case) followed by
/// whitespace, `>` or the end. As ClamAV looks for it, `<!` runs to the next `>`, and the byte
/// after `<` that does not continue an end tag is not looked at again (`<</script>` and
/// `</scrip</script>` hide the end tag).
fn script_content_end(b: &[u8], i: usize, name: &[u8]) -> usize {
    let mut j = i;
    while let Some(p) = memchr::memchr(b'<', &b[j..]) {
        let at = j + p;
        match b.get(at + 1) {
            Some(b'!') => match memchr::memchr(b'>', &b[at + 2..]) {
                Some(q) => j = at + 2 + q + 1,
                None => return b.len(),
            },
            Some(b'/') => {
                let mut k = at + 2;
                for &n in name {
                    match b.get(k) {
                        Some(c) if c.to_ascii_lowercase() == n => k += 1,
                        _ => break,
                    }
                }
                if k == at + 2 + name.len() && b.get(k).is_none_or(|&c| c == b'>' || html_ws(c)) {
                    return at;
                }
                j = k + 1;
            }
            _ => j = at + 2,
        }
        if j >= b.len() {
            break;
        }
    }
    b.len()
}

/// Text of a `<script>` element for the script output: a range of the input, or text put together
/// around a decoded script block (and whether it runs to the end of the input).
enum Script {
    Raw(usize, usize),
    Decoded(Vec<u8>, bool),
}

/// For an opening `<script>` tag as written to `nocomment` whose first `language` attribute is
/// `jscript.encode` or `vbscript.encode`: the tag written again with that value replaced by
/// `javascript` or `vbscript` and every value in double quotes, which ClamAV inserts before the
/// content of such an element (other `language` values and `type` do not count).
fn encoded_script_tag(t: &[u8]) -> Option<Vec<u8>> {
    memchr::memmem::find(t, b"language=")?;
    let mut attrs: Vec<(&[u8], Option<&[u8]>)> = Vec::new();
    let mut k = b"<script".len();
    while k < t.len() && t[k] != b'>' {
        if t[k] == b' ' {
            k += 1;
            continue;
        }
        let n = k;
        while k < t.len() && !matches!(t[k], b' ' | b'>' | b'=') {
            k += 1;
        }
        let name = &t[n..k];
        let mut value = None;
        if t.get(k) == Some(&b'=') {
            k += 1;
            let v = k;
            // a quoted value ends at a quote followed by a space, `>` or the end
            let close = (t.get(k) == Some(&b'"'))
                .then(|| (k + 1..t.len()).find(|&q| t[q] == b'"' && t.get(q + 1).is_none_or(|&c| c == b' ' || c == b'>')))
                .flatten();
            if let Some(q) = close {
                value = Some(&t[v + 1..q]);
                k = q + 1;
            } else {
                while k < t.len() && !matches!(t[k], b' ' | b'>') {
                    k += 1;
                }
                value = Some(&t[v..k]);
            }
        }
        attrs.push((name, value));
    }
    let lang = attrs.iter().position(|a| a.0 == b"language")?;
    let with: &[u8] = match attrs[lang].1? {
        b"jscript.encode" => b"javascript",
        b"vbscript.encode" => b"vbscript",
        _ => return None,
    };
    let mut o = b"<script".to_vec();
    for (k, (name, value)) in attrs.iter().enumerate() {
        o.push(b' ');
        o.extend_from_slice(name);
        if let Some(v) = value {
            o.extend_from_slice(b"=\"");
            o.extend_from_slice(if k == lang { with } else { v });
            o.push(b'"');
        }
    }
    o.push(b'>');
    Some(o)
}

/// Encoded script elements decoded at most per input (each one normalises the input again).
const MAX_ENCODED: usize = 16;

/// An encoded `<script>` element (see [`encoded_script_tag`]) whose content starts at `start`. Up
/// to `verbatim_end`, the first `#@~^` after it, its content is copied (`nocomment_verbatim`) and
/// does not end at `</script>`; without a block that is the rest of the input. There the decoded
/// text of the block (`screnc`) has been put in place of the block, followed by ordinary script
/// content. The script text has the marker and length field as a line comment before the decoded
/// text (`field`).
struct Encoded {
    start: usize,
    verbatim_end: usize,
    field: Option<Vec<u8>>,
    /// Bytes of the length field or trailer the input ended in, written at the end of `nocomment`.
    pending: Vec<u8>,
    /// The input ended in an escape: the script text gets a last `@`.
    dangling: bool,
}

/// Content of an encoded script before its block, for `nocomment`: lowercased, CR and NUL dropped,
/// each line feed as a space, everything else as it is (tags, comments, references, whitespace).
fn nocomment_verbatim(s: &[u8], out: &mut Vec<u8>) {
    for &c in s {
        match c {
            b'\r' | 0 => {}
            b'\n' => out.push(b' '),
            _ => out.push(c.to_ascii_lowercase()),
        }
    }
}

/// Script or style content for `nocomment`: whitespace, CR and NUL dropped, single quotes as
/// double quotes, character references decoded, lowercased.
fn nocomment_script(s: &[u8], out: &mut Vec<u8>) {
    let mut j = 0;
    while j < s.len() {
        let c = s[j];
        if c == 0 || html_ws(c) {
            j += 1;
        } else {
            j += push_char(s, j, out, if c == b'\'' { b'"' } else { c.to_ascii_lowercase() });
        }
    }
}

/// Script output as ClamAV produces it from the `<script>` elements of an HTML document (observed
/// with `sigtool --html-normalise`, file `javascript`): each element as `<script>`, its tokens,
/// `</script>`, joined by newlines. Tokens are lowercased and separated by a space only between
/// two words; strings are written in double quotes and adjacent `"a"+"b"` joined; comments `/*...*/`
/// and line comments, which end at the next whitespace byte other than CR, are dropped; numbers are rewritten; names declared with `var`,
/// `function` and function parameters become `n000`, `n001`, ... in their scope.
struct ScriptNorm {
    out: Vec<u8>,
    scopes: Vec<Vec<(Vec<u8>, u32)>>,
    /// For each open `{`: whether it opened a scope.
    braces: Vec<bool>,
    next_name: u32,
}

#[derive(Clone, Copy, PartialEq)]
enum JsTok {
    None,
    Word,
    Str,
    Punct(u8),
}

impl ScriptNorm {
    fn new() -> Self {
        ScriptNorm { out: Vec::new(), scopes: vec![Vec::new()], braces: Vec::new(), next_name: 0 }
    }

    fn lookup(&self, name: &[u8]) -> Option<u32> {
        self.scopes.iter().rev().find_map(|s| s.iter().rev().find(|(n, _)| n == name).map(|&(_, k)| k))
    }

    /// One element's content; `at_eof`: it runs to the end of the input (its last word is cut off).
    fn element(&mut self, s: &[u8], at_eof: bool) {
        if !self.out.is_empty() {
            self.out.push(b'\n');
        }
        // names are numbered per element
        self.scopes.truncate(1);
        self.scopes[0].clear();
        self.next_name = 0;
        // NUL bytes are not seen at all (they do not even separate words)
        let s: std::borrow::Cow<[u8]> = if memchr::memchr(0, s).is_some() { s.iter().copied().filter(|&c| c != 0).collect::<Vec<u8>>().into() } else { s.into() };
        let s = &s[..];
        let start_out = self.out.len();
        // where in `out` the last word starts, if it ends at the end of the text
        let mut word_at_end: Option<usize> = None;
        self.out.extend_from_slice(b"<script>");
        let mut last = JsTok::None;
        // index in `out` of the last string's closing quote and of a `+` after it
        let mut last_str: Option<usize> = None;
        let mut plus_after_str = false;
        // declarations: after `var` (also after `,` at the same depth), after `function`, its parameters
        let mut decl_var: Option<i32> = None;
        let mut want_name = false;
        let mut fn_pending: Vec<(Vec<u8>, u32)> = Vec::new();
        // 1: after `function`, 2: after its name, 3: in its parameter list (4: a parameter may
        // follow), 5: before its body
        let mut fn_state = 0u8;
        let mut paren_open: u32 = 0;
        let mut depth: i32 = 0;
        let mut i = 0;
        while i < s.len() {
            let c = s[i];
            // whitespace, other control bytes, backquote and bytes >= 0x7f only separate words
            if c <= b' ' || c >= 0x7f || c == b'`' {
                i += 1;
                continue;
            }
            if c == b'/' && s.get(i + 1) == Some(&b'*') {
                i = memchr::memmem::find(&s[i + 2..], b"*/").map_or(s.len(), |p| i + 2 + p + 2);
                continue;
            }
            if c == b'/' && s.get(i + 1) == Some(&b'/') {
                // a line comment runs to the next whitespace byte other than CR
                i = s[i + 2..].iter().position(|&x| x != b'\r' && html_ws(x)).map_or(s.len(), |p| i + 2 + p);
                continue;
            }
            if c == b'"' || c == b'\'' {
                // up to the closing quote (an unclosed one takes in the end tag's text)
                let mut j = i + 1;
                while j < s.len() && s[j] != c {
                    j += if s[j] == b'\\' { 2 } else { 1 };
                }
                let v = js_string(&s[i + 1..j.min(s.len())]);
                i = (j + 1).min(s.len());
                if let (Some(q), true) = (last_str, plus_after_str) {
                    // `"a"+"b"`: drop the `+` and the closing quote, append
                    self.out.truncate(q);
                } else {
                    self.out.push(b'"');
                }
                self.out.extend_from_slice(&v);
                last_str = Some(self.out.len());
                self.out.push(b'"');
                plus_after_str = false;
                last = JsTok::Str;
                want_name = false;
                continue;
            }
            let name_byte = |k: usize| s[k].is_ascii_alphanumeric() || s[k] == b'_' || s[k] == b'$' || (s[k] == b'\\' && s.get(k + 1) == Some(&b'u'));
            if name_byte(i) {
                let start = i;
                while i < s.len() && name_byte(i) {
                    i += if s[i] == b'\\' { 2 } else { 1 };
                }
                let i_end = i.min(s.len());
                i = i_end;
                let mut word = s[start..i].to_vec();
                // `\u` in a name stays as `\`
                if word.contains(&b'\\') {
                    word = word.iter().enumerate().filter(|&(k, &x)| !(x == b'u' && k > 0 && word[k - 1] == b'\\')).map(|(_, &x)| x).collect();
                }
                if c.is_ascii_digit() {
                    // a number: digits, or digits '.' digits (maybe none) with an optional exponent
                    // (`e` taken even without digits after it)
                    let int_end = start + word.iter().take_while(|d| d.is_ascii_digit()).count();
                    i = int_end;
                    let mut end = int_end;
                    let mut float = false;
                    if s.get(end) == Some(&b'.') {
                        float = true;
                        end += 1;
                        while end < s.len() && s[end].is_ascii_digit() {
                            end += 1;
                        }
                        if matches!(s.get(end), Some(b'e' | b'E')) {
                            end += 1;
                            let sign = matches!(s.get(end), Some(b'+' | b'-')) as usize;
                            if s.get(end + sign).is_some_and(|d| d.is_ascii_digit()) {
                                end += sign;
                                while end < s.len() && s[end].is_ascii_digit() {
                                    end += 1;
                                }
                            }
                        }
                        i = end;
                    }
                    let text = std::str::from_utf8(&s[start..end]).unwrap_or("0").trim_end_matches(['e', 'E']);
                    word = if float {
                        js_float(text.parse::<f64>().unwrap_or(0.0)).into_bytes()
                    } else {
                        text.parse::<i64>().unwrap_or(-1).to_string().into_bytes()
                    };
                } else if last != JsTok::Punct(b'.') {
                    if word == b"var" {
                        decl_var = Some(depth);
                        want_name = true;
                    } else if word == b"function" {
                        fn_state = 1;
                        want_name = false;
                    } else if want_name || fn_state == 1 || fn_state == 4 {
                        let k = self.next_name;
                        self.next_name += 1;
                        if want_name {
                            self.scopes.last_mut().unwrap().push((word.clone(), k));
                            want_name = false;
                        } else {
                            fn_pending.push((word.clone(), k));
                            fn_state = if fn_state == 1 { 2 } else { 3 };
                        }
                        word = format!("n{k:03}").into_bytes();
                    } else {
                        if fn_state != 3 {
                            fn_state = 0;
                        }
                        // parameters are known from the parameter list on
                        if let Some(k) = fn_pending.iter().rev().find(|(n, _)| *n == word).map(|&(_, k)| k).or_else(|| self.lookup(&word)) {
                            word = format!("n{k:03}").into_bytes();
                        }
                    }
                }
                word_at_end = (i == s.len()).then_some(self.out.len());
                if last == JsTok::Word {
                    self.out.push(b' ');
                }
                self.out.extend(word.iter().map(|b| b.to_ascii_lowercase()));
                last = JsTok::Word;
                plus_after_str = false;
                continue;
            }
            // punctuation
            if c == b'#' || c == b'@' {
                i += 1;
                continue;
            }
            if c == b'\\' {
                // dropped; a space after a word and whitespace, and one before a word or another
                // backslash (not after `.`)
                if last == JsTok::Word && i > 0 && s[i - 1] <= b' ' {
                    self.out.push(b' ');
                }
                if s.get(i + 1).is_some_and(|&n| n.is_ascii_alphanumeric() || n == b'_' || n == b'$' || n == b'\\') && self.out.last() != Some(&b'.') {
                    self.out.push(b' ');
                    last = JsTok::None;
                }
                plus_after_str = false;
                i += 1;
                continue;
            }
            fn_state = match (fn_state, c) {
                (1 | 2, b'(') => 4,
                // other punctuation does not end the wait for the name
                (1, _) => 1,
                (3 | 4, b',') => 4,
                // with no parameter named, the wait goes on after `)` up to the body
                (4, b'{') => 5,
                (4, _) => 4,
                (3, b')') => 5,
                (3, _) => 3,
                (5, b'{') => 5,
                _ => 0,
            };
            match c {
                b'(' => {
                    depth += 1;
                    paren_open += 1;
                }
                b')' => {
                    depth -= 1;
                    paren_open = paren_open.saturating_sub(1);
                }
                // only a function body opens a scope for names
                b'{' => {
                    depth += 1;
                    let body = fn_state == 5;
                    if body {
                        self.scopes.push(std::mem::take(&mut fn_pending));
                    }
                    fn_pending.clear();
                    fn_state = 0;
                    self.braces.push(body);
                }
                b'}' => {
                    depth -= 1;
                    if self.braces.pop() == Some(true) && self.scopes.len() > 1 {
                        self.scopes.pop();
                    }
                }
                b'[' => depth += 1,
                b']' => depth -= 1,
                b',' if decl_var == Some(depth) => want_name = true,
                // a `var` without a name waits on past `;` inside brackets
                b';' => {
                    decl_var = None;
                    want_name &= depth != 0;
                }
                _ => {}
            }
            plus_after_str = c == b'+' && last == JsTok::Str;
            self.out.push(c);
            last = JsTok::Punct(c);
            i += 1;
        }
        // at the end of the input the last word is lost
        if let (true, Some(w)) = (at_eof, word_at_end) {
            self.out.truncate(w);
        }
        // an unclosed parenthesis is closed after the end tag's text
        self.out.extend(std::iter::repeat_n(b')', paren_open as usize));
        // no second end tag after text that ends with one (an encoded element running to the end)
        if !self.out[start_out..].ends_with(b"</script>") {
            self.out.extend_from_slice(b"</script>");
        }
    }
}

/// A number with a fraction, as ClamAV writes it: like printf `%g` (6 significant digits, trailing
/// zeros dropped, an exponent below -4 or from 6 on written as `e+XX`).
fn js_float(v: f64) -> String {
    fn trim(s: &str) -> &str {
        if s.contains('.') { s.trim_end_matches('0').trim_end_matches('.') } else { s }
    }
    if v == 0.0 || !v.is_finite() {
        return if v == 0.0 { "0".into() } else { format!("{v}") };
    }
    let e = format!("{v:.5e}");
    let (m, x) = e.split_once('e').unwrap_or((&e, "0"));
    let x: i32 = x.parse().unwrap_or(0);
    if !(-4..6).contains(&x) {
        return format!("{}e{}{:02}", trim(m), if x < 0 { '-' } else { '+' }, x.abs());
    }
    trim(&format!("{v:.*}", (5 - x) as usize)).to_string()
}

/// String content for the script output: escapes decoded (`\n`, `\r`, `\t`, `\v`, `\f` as a space,
/// `\b`, `\0` as 0x01, `\xHH`, `\uHHHH` as UTF-8; `\x` with two other bytes as 0xff, `\x` or `\u`
/// without enough bytes as `\`, any other escaped byte as itself), whitespace as a space,
/// lowercased.
fn js_string(t: &[u8]) -> Vec<u8> {
    let hex = |s: &[u8]| -> Option<u32> { std::str::from_utf8(s).ok().and_then(|h| u32::from_str_radix(h, 16).ok()).filter(|_| s.iter().all(u8::is_ascii_hexdigit)) };
    let mut v = Vec::with_capacity(t.len());
    let mut k = 0;
    while k < t.len() {
        let x = t[k];
        k += 1;
        if x != b'\\' || k == t.len() {
            v.push(if html_ws(x) { b' ' } else { x.to_ascii_lowercase() });
            continue;
        }
        let e = t[k];
        k += 1;
        match e {
            b'n' | b'r' | b't' | b'v' | b'f' => v.push(b' '),
            b'b' => v.push(0x08),
            b'0' => v.push(0x01),
            b'x' if k + 2 <= t.len() => {
                v.push(hex(&t[k..k + 2]).map_or(0xff, |h| (h as u8).to_ascii_lowercase()).max(1));
                k += 2;
            }
            b'u' if k + 4 <= t.len() && hex(&t[k..k + 4]).is_some() => {
                let cp = hex(&t[k..k + 4]).unwrap_or(0);
                k += 4;
                match cp {
                    0 => v.push(1),
                    1..0x80 => v.push((cp as u8).to_ascii_lowercase()),
                    0x80..0x800 => v.extend_from_slice(&[0xc0 | (cp >> 6) as u8, 0x80 | (cp & 0x3f) as u8]),
                    _ => v.extend_from_slice(&[0xe0 | (cp >> 12) as u8, 0x80 | ((cp >> 6) & 0x3f) as u8, 0x80 | (cp & 0x3f) as u8]),
                }
            }
            b'x' | b'u' => v.push(b'\\'),
            _ => v.push(if html_ws(e) { b' ' } else { e.to_ascii_lowercase() }),
        }
    }
    v
}

/// `notags`: lowercased text; whitespace runs become one space (dropped at the start); a tag, a
/// comment, a character reference or another control byte becomes one space; script and style
/// content is dropped except for its bytes >= 0x80; the `href` of `<a>` and the `src` of `<img>`
/// are inserted in their original case before the text or tag that follows. A run of bytes >= 0x80
/// comes out with its last byte replaced by the one before it, or as NUL if it is a single byte.
fn html_notags(b: &[u8], enc: &[Encoded]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len() / 2);
    let mut quotes = QuoteIndex::default();
    // Whether the last byte below 0x80 written was a space: output for bytes >= 0x80 leaves it as is.
    let mut last_space = false;
    let space = |out: &mut Vec<u8>, last_space: &mut bool| {
        if !*last_space {
            out.push(b' ');
            *last_space = true;
        }
    };
    let mut link: Option<Vec<u8>> = None;
    let flush = |out: &mut Vec<u8>, link: &mut Option<Vec<u8>>, last_space: &mut bool| {
        if let Some(l) = link.take() {
            out.extend_from_slice(&l);
            out.push(b' ');
            *last_space = true;
        }
    };
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        match c {
            b' ' | b'\t' | b'\n' | 0x0b | 0x0c => {
                if !out.is_empty() {
                    space(&mut out, &mut last_space);
                }
                i += 1;
            }
            b'\r' | 0 => i += 1,
            b'<' => {
                flush(&mut out, &mut link, &mut last_space);
                space(&mut out, &mut last_space);
                if b.get(i + 1) == Some(&b'!') {
                    i = memchr::memchr(b'>', &b[i..]).map_or(b.len(), |p| i + p + 1);
                    continue;
                }
                let (next, script) = html_tag(b, i, &mut quotes, None);
                link = notags_link(&b[i..next]);
                i = next;
                if let Some(name) = script {
                    // dropped up to `</name` and the byte after it, except bytes >= 0x80; an encoded
                    // script also over the part copied as it is
                    let from = enc.iter().find(|e| e.start == i).map_or(i, |e| e.verbatim_end);
                    let end = script_content_end(b, from, name);
                    let mut j = i;
                    while let Some(p) = b[j..end].iter().position(|&c| c >= 0x80) {
                        j = notags_high(&b[..end], j + p, &mut out);
                    }
                    i = (end + 3 + name.len()).min(b.len());
                    space(&mut out, &mut last_space);
                }
            }
            b'&' => {
                flush(&mut out, &mut link, &mut last_space);
                let r = &b[i + 1..];
                let n = if r.first() == Some(&b'#') {
                    let hex = matches!(r.get(1), Some(b'x' | b'X'));
                    let s = 1 + hex as usize;
                    s + r[s..].iter().take_while(|c| if hex { c.is_ascii_hexdigit() } else { c.is_ascii_digit() }).count()
                } else {
                    r.iter().take_while(|c| c.is_ascii_alphanumeric()).count()
                };
                i += 1 + n + (r.get(n) == Some(&b';')) as usize;
                space(&mut out, &mut last_space);
            }
            0x80.. => {
                flush(&mut out, &mut link, &mut last_space);
                i = notags_high(b, i, &mut out);
            }
            0x01..=0x1f => {
                flush(&mut out, &mut link, &mut last_space);
                space(&mut out, &mut last_space);
                i += 1;
            }
            _ => {
                flush(&mut out, &mut link, &mut last_space);
                out.push(c.to_ascii_lowercase());
                last_space = false;
                i += 1;
            }
        }
    }
    out
}

/// A run of bytes >= 0x80 at `b[i]` for `notags`; returns the position after it. The run is taken
/// in groups of three bytes; the last byte of each group is replaced by the one before it, or by
/// NUL in a group of one.
fn notags_high(b: &[u8], i: usize, out: &mut Vec<u8>) -> usize {
    let n = b[i..].iter().take_while(|&&c| c >= 0x80).count();
    for g in b[i..i + n].chunks(3) {
        out.extend_from_slice(&g[..g.len() - 1]);
        out.push(if g.len() > 1 { g[g.len() - 2] } else { 0 });
    }
    i + n
}

/// The link `notags` inserts for a tag (`t` is its source text): the first `href` of `<a>` or `src`
/// of `<img>`, character references decoded (not lowercased), whitespace runs as one space;
/// none for a `data:` URI.
fn notags_link(t: &[u8]) -> Option<Vec<u8>> {
    let t = t.strip_prefix(b"<")?;
    let t = &t[t.iter().take_while(|&&c| html_ws(c)).count()..];
    let n = t.iter().take_while(|&&c| !html_ws(c) && c != b'>').count();
    let want: &[u8] = if t[..n].eq_ignore_ascii_case(b"a") {
        b"href"
    } else if t[..n].eq_ignore_ascii_case(b"img") {
        b"src"
    } else {
        return None;
    };
    let mut j = n;
    while j < t.len() {
        while j < t.len() && html_ws(t[j]) {
            j += 1;
        }
        let a = j;
        while j < t.len() && !html_ws(t[j]) && !matches!(t[j], b'=' | b'>') {
            j += 1;
        }
        let attr = &t[a..j];
        while j < t.len() && html_ws(t[j]) {
            j += 1;
        }
        if t.get(j) != Some(&b'=') {
            if j >= t.len() || t[j] == b'>' || attr.is_empty() {
                return None;
            }
            continue;
        }
        j += 1;
        while j < t.len() && html_ws(t[j]) {
            j += 1;
        }
        let (v, next) = match t.get(j) {
            Some(&q) if q == b'"' || q == b'\'' => {
                let e = t[j + 1..].iter().position(|&x| x == q).map_or(t.len(), |p| j + 1 + p);
                (&t[(j + 1).min(e)..e], e + 1)
            }
            _ => {
                let e = t[j..].iter().position(|&x| html_ws(x) || x == b'>').map_or(t.len(), |p| j + p);
                (&t[j..e], e)
            }
        };
        if attr.eq_ignore_ascii_case(want) {
            if v.starts_with(b"data:") {
                return None;
            }
            let mut out = Vec::with_capacity(v.len());
            let mut k = 0;
            while k < v.len() {
                let c = v[k];
                if html_ws(c) {
                    if out.last() != Some(&b' ') {
                        out.push(b' ');
                    }
                    k += 1;
                } else if c == 0 {
                    k += 1;
                } else {
                    k += push_char(v, k, &mut out, c);
                }
            }
            // a value starting with whitespace and having whitespace after its first word is cut
            // to that word's length (so it loses the word's last byte)
            if out.first() == Some(&b' ') {
                let w = out[1..].iter().take_while(|&&c| c != b' ').count();
                if w + 1 < out.len() {
                    out.truncate(w);
                }
            }
            return Some(out);
        }
        j = next;
    }
    None
}

#[derive(Clone, Copy, Debug)]
pub struct Section {
    pub raw_off: u32,
    pub raw_size: u32,
}

#[derive(Default, Debug)]
pub struct ExeInfo {
    pub ep: Option<u64>,
    pub sections: Vec<Section>,
}

fn rd16(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o.checked_add(2)?).map(|s| u16::from_le_bytes(s.try_into().unwrap()))
}
fn rd32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o.checked_add(4)?).map(|s| u32::from_le_bytes(s.try_into().unwrap()))
}
fn rd64(b: &[u8], o: usize) -> Option<u64> {
    b.get(o..o.checked_add(8)?).map(|s| u64::from_le_bytes(s.try_into().unwrap()))
}
fn rd16_be(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o.checked_add(2)?).map(|s| u16::from_be_bytes(s.try_into().unwrap()))
}
fn rd32_be(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o.checked_add(4)?).map(|s| u32::from_be_bytes(s.try_into().unwrap()))
}
fn rd64_be(b: &[u8], o: usize) -> Option<u64> {
    b.get(o..o.checked_add(8)?).map(|s| u64::from_be_bytes(s.try_into().unwrap()))
}

fn pe_offset(b: &[u8]) -> Option<usize> {
    let off = rd32(b, 0x3c)? as usize;
    (b.get(off..off.checked_add(4)?)? == b"PE\0\0").then_some(off)
}

pub fn pe_info(b: &[u8]) -> Option<ExeInfo> {
    let pe = pe_offset(b)?;
    let nsect = rd16(b, pe.checked_add(6)?)? as usize;
    let opt_size = rd16(b, pe.checked_add(20)?)? as usize;
    let opt = pe.checked_add(24)?;
    let ep_rva = rd32(b, opt.checked_add(16)?)?;
    let file_align = rd32(b, opt.checked_add(36)?).unwrap_or(0x200).max(1);
    let st = opt.checked_add(opt_size)?;
    let mut sections = Vec::with_capacity(nsect.min(96));
    let mut ep = None;
    for i in 0..nsect.min(96) {
        let s = st.checked_add(i * 40)?;
        let (vsize, va, rsize, mut roff) = (
            rd32(b, s.checked_add(8)?)?,
            rd32(b, s.checked_add(12)?)?,
            rd32(b, s.checked_add(16)?)?,
            rd32(b, s.checked_add(20)?)?,
        );
        if file_align >= 0x200 {
            roff &= !0x1ff;
        }
        sections.push(Section { raw_off: roff, raw_size: rsize });
        let span = vsize.max(rsize);
        if ep.is_none() && ep_rva >= va && ep_rva < va.saturating_add(span) {
            ep = Some(roff as u64 + (ep_rva - va) as u64);
        }
    }
    if ep.is_none() {
        ep = Some(ep_rva as u64);
    }
    Some(ExeInfo { ep, sections })
}

pub fn elf_info(b: &[u8]) -> Option<ExeInfo> {
    let class64 = match *b.get(4)? {
        1 => false,
        2 => true,
        _ => return None,
    };
    let le = match *b.get(5)? {
        1 => true,
        2 => false,
        _ => return None,
    };
    let r16 = |o| if le { rd16(b, o) } else { rd16_be(b, o) };
    let r32 = |o| if le { rd32(b, o) } else { rd32_be(b, o) };
    let r64 = |o| if le { rd64(b, o) } else { rd64_be(b, o) };

    let (entry, phoff, shoff, phentsize, phnum, shentsize, shnum) = if class64 {
        (
            r64(24)?,
            r64(32)? as usize,
            r64(40)? as usize,
            r16(54)? as usize,
            r16(56)? as usize,
            r16(58)? as usize,
            r16(60)? as usize,
        )
    } else {
        (
            r32(24)? as u64,
            r32(28)? as usize,
            r32(32)? as usize,
            r16(42)? as usize,
            r16(44)? as usize,
            r16(46)? as usize,
            r16(48)? as usize,
        )
    };

    let mut ep = None;
    if phentsize >= if class64 { 56 } else { 32 } {
        for i in 0..phnum.min(256) {
            let Some(p) = phoff.checked_add(i.checked_mul(phentsize)?) else { break };
            let Some(ptype) = r32(p) else { break };
            if ptype != 1 {
                continue; // PT_LOAD
            }
            let (off, vaddr, filesz) = if class64 {
                let (Some(o), Some(v), Some(f)) = (
                    p.checked_add(8).and_then(&r64),
                    p.checked_add(16).and_then(&r64),
                    p.checked_add(32).and_then(&r64),
                ) else {
                    break;
                };
                (o, v, f)
            } else {
                let (Some(o), Some(v), Some(f)) = (
                    p.checked_add(4).and_then(&r32),
                    p.checked_add(8).and_then(&r32),
                    p.checked_add(16).and_then(&r32),
                ) else {
                    break;
                };
                (o as u64, v as u64, f as u64)
            };
            if entry >= vaddr && entry < vaddr.saturating_add(filesz) {
                ep = Some(off.saturating_add(entry - vaddr));
                break;
            }
        }
    }

    // Parse section headers so S<n>, SE<n>, SL, and NumberOfSections work on ELF too.
    let mut sections = Vec::new();
    let min_sh = if class64 { 64 } else { 40 };
    if shoff > 0 && shentsize >= min_sh && shnum > 0 {
        for i in 0..shnum.min(256) {
            let Some(s) = shoff.checked_add(i.checked_mul(shentsize)?) else { break };
            let (off, size) = if class64 {
                let (Some(o), Some(sz)) = (
                    s.checked_add(24).and_then(&r64),
                    s.checked_add(32).and_then(&r64),
                ) else {
                    break;
                };
                (o, sz)
            } else {
                let (Some(o), Some(sz)) = (
                    s.checked_add(16).and_then(&r32),
                    s.checked_add(20).and_then(&r32),
                ) else {
                    break;
                };
                (o as u64, sz as u64)
            };
            if let (Ok(ro), Ok(rs)) = (u32::try_from(off), u32::try_from(size)) {
                sections.push(Section { raw_off: ro, raw_size: rs });
            }
        }
    }
    Some(ExeInfo { ep, sections })
}

/// Parse Mach-O 32/64-bit headers (and single-arch slice of Fat binaries)
/// for entry point (`LC_MAIN` / `LC_UNIXTHREAD`) and sections (`LC_SEGMENT` / `LC_SEGMENT_64`).
pub fn macho_info(b: &[u8]) -> Option<ExeInfo> {
    if b.len() < 28 {
        return None;
    }
    // Fat binary (`0xCAFEBABE` big-endian): parse first architecture slice (non-recursive!)
    if b.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) {
        let nfat = rd32_be(b, 4)?;
        if nfat == 0 || nfat >= 45 {
            return None;
        }
        let slice_off = rd32_be(b, 16)? as usize;
        let slice_sz = rd32_be(b, 20)? as usize;
        if slice_off < 28 {
            return None;
        }
        let sub = b.get(slice_off..slice_off.checked_add(slice_sz)?)?;
        let mut info = macho_single_info(sub)?;
        if let Some(ep) = &mut info.ep {
            *ep = ep.saturating_add(slice_off as u64);
        }
        for s in &mut info.sections {
            s.raw_off = s.raw_off.saturating_add(slice_off as u32);
        }
        return Some(info);
    }
    macho_single_info(b)
}

fn macho_single_info(b: &[u8]) -> Option<ExeInfo> {
    if b.len() < 28 {
        return None;
    }
    let m_le = rd32(b, 0)?;

    let (is64, le) = match m_le {
        0xFEEDFACE => (false, true),
        0xFEEDFACF => (true, true),
        0xCEFAEDFE => (false, false),
        0xCFFAEDFE => (true, false),
        _ => return None,
    };
    let r32 = |o| if le { rd32(b, o) } else { rd32_be(b, o) };
    let r64 = |o| if le { rd64(b, o) } else { rd64_be(b, o) };

    let ncmds = r32(16)? as usize;
    let mut off = if is64 { 32usize } else { 28usize };
    let mut ep = None;
    let mut sections = Vec::new();

    for _ in 0..ncmds.min(256) {
        let Some(cmd) = r32(off) else { break };
        let Some(cmdsize) = r32(off + 4).map(|x| x as usize) else { break };
        if cmdsize < 8 || off.checked_add(cmdsize).is_none_or(|e| e > b.len()) {
            break;
        }
        match cmd {
            0x1 => {
                // LC_SEGMENT (32-bit): 56-byte segment_command + nsects * 68-byte section
                if cmdsize >= 56 {
                    let nsects = r32(off + 48).unwrap_or(0) as usize;
                    for si in 0..nsects.min(256) {
                        let so = off + 56 + si * 68;
                        if so + 68 > off + cmdsize {
                            break;
                        }
                        if let (Some(sz), Some(foff)) = (r32(so + 36), r32(so + 40)) {
                            sections.push(Section { raw_off: foff, raw_size: sz });
                        }
                    }
                }
            }
            0x19 => {
                // LC_SEGMENT_64: 72-byte segment_command_64 + nsects * 80-byte section_64
                if cmdsize >= 72 {
                    let nsects = r32(off + 64).unwrap_or(0) as usize;
                    for si in 0..nsects.min(256) {
                        let so = off + 72 + si * 80;
                        if so + 80 > off + cmdsize {
                            break;
                        }
                        if let (Some(sz), Some(foff)) = (r64(so + 40), r32(so + 48)) {
                            if let Ok(sz32) = u32::try_from(sz) {
                                sections.push(Section { raw_off: foff, raw_size: sz32 });
                            }
                        }
                    }
                }
            }
            0x8000_0028 => {
                // LC_MAIN: entryoff is u64 at off + 8 (direct file offset!)
                if cmdsize >= 24 {
                    if let Some(entryoff) = r64(off + 8) {
                        ep = Some(entryoff);
                    }
                }
            }
            _ => {}
        }
        off += cmdsize;
    }
    Some(ExeInfo { ep, sections })
}
