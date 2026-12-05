//! YARA `.yar` / `.yara` rule parser that compiles common YARA rules directly into
//! scour's trigger-indexed logical signature engine.
//!
//! Rules are delimited by a lexer that follows YARA's token syntax (comments, text
//! strings, regular expressions, hex strings), so quotes, braces or slashes inside a
//! string or regex cannot desynchronise it. A rule that cannot be delimited, uses
//! syntax outside the subset below, or is `private` / `global` is counted as skipped,
//! and parsing resumes at the next rule header.
//!
//! Supported YARA subset:
//! - Strings: `"escaped text"` (`ascii`, `wide`, `nocase`, `fullword`, `base64`, `base64wide`,
//!   also with an alphabet: one string per text YARA searches; `xor`, `xor(k)`, `xor(lo-hi)`: one
//!   string searched in every form), `{ hex ?? [min-max] (AA|BB) }`,
//!   `/regex/is` (`nocase`, `ascii`, `wide`: each character followed by a NUL byte, `fullword` when
//!   a start admits only one match)
//! - Conditions: `$id`, `#id` compared with a number (not on regex strings), `$id at N`,
//!   `$id in (x..y)` (also `filesize - N` bounds), `#id in (x..y)`, `@id[i]` compared with a
//!   number, `and`, `or`, `not`, parentheses, `true`, `false`, `any` / `all` / `none` / `N of`
//!   `them` / `($prefix*, $id, ...)`, `uintN(N)` / `intN(N)` (also big endian, optionally `& mask`)
//!   `==` / `!=` a number -> the value's bytes anchored at the offset, other comparisons of integer
//!   expressions over `uintN` / `intN` reads (also at offsets read from the data), `filesize`,
//!   numbers, `+ - * & | ^ ~` -> an integer test with YARA's undefined values, `filesize` compared
//!   with a number (with KB/MB suffixes) -> size range, references to earlier rules of the file (private
//!   ones included), whose condition and strings are inlined. Where size tests apply to only some
//!   `or` alternatives, the rule becomes one signature per alternative (same name); an
//!   alternative with no string term skips the rule.
//!
//! YARA stops matching a regular expression, or a part of a hex string that is not a plain byte
//! sequence, after about 4096 bytes (it splits hex strings at jumps over 200 bytes). scour has no
//! such limit, so a rule with a string that can match more than 4096 bytes this way may report a
//! match YARA misses; such rules are loaded (their text is satisfied) and counted in the compile
//! summary.

use crate::db::{
    ELF_PROP_MACHINE, ELF_PROP_NUM_SECTIONS, ELF_PROP_NUM_SEGMENTS, ELF_PROP_TYPE, IT_ADD, IT_AND, IT_BE,
    IT_DOTNET_IS, IT_ELF_PROP, IT_EQ, IT_GE, IT_GT, IT_LE, IT_LT, IT_MUL, IT_NE, IT_NEG, IT_NOT, IT_NUM, IT_OR,
    IT_PE_EXPORTS, IT_PE_IMPHASH, IT_PE_IMPORTS, IT_PE_PROP, IT_PE_SEC_IDX, IT_READ, IT_SIGNED, IT_SIZE, IT_STACK,
    IT_SUB, IT_XOR, PE_PROP_CHARS, PE_PROP_IS_32, PE_PROP_IS_64, PE_PROP_IS_DLL, PE_PROP_IS_PE, PE_PROP_MACHINE,
    PE_PROP_NUM_EXPORTS, PE_PROP_NUM_SECTIONS, PE_PROP_NUM_SIGS, PE_PROP_SUBSYSTEM, PE_PROP_TIMESTAMP,
};
use anyhow::{bail, Result};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq)]
pub enum YaraStringKind {
    Hex(String), // ClamAV hex pattern string
    Regex { pat: String, flags: u8 },
    /// An integer test program (`db::IT_NUM` ...): a comparison over integers read from the data.
    Test(Vec<u8>),
}

#[derive(Debug, Clone)]
pub struct YaraString {
    pub id: String, // e.g. "$a"
    pub kind: YaraStringKind,
    pub nocase: bool,
    pub wide: bool,
    pub ascii: bool,
    pub fullword: bool,
    /// `xor(lo-hi)`: the text is searched with each key in `lo..=hi` applied to every byte of
    /// each form (after the wide interleaving).
    pub xor: Option<(u8, u8)>,
    /// Where the match must start (`at`, `in`, `@a[i]`, integer reads). `None` for the rule's own
    /// strings, which match anywhere.
    pub offset: Option<StrOffset>,
}

impl YaraString {
    /// Whether `o` matches what `self` matches (ids aside).
    fn same_pattern(&self, o: &YaraString) -> bool {
        (&self.kind, self.nocase, self.wide, self.ascii, self.fullword, self.xor, self.offset) == (&o.kind, o.nocase, o.wide, o.ascii, o.fullword, o.xor, o.offset)
    }
}

/// A match start in `a..=a + range` bytes from the start of the data, or from its end (the end
/// of a `filesize - a` bound) with `from_end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrOffset {
    pub from_end: bool,
    pub a: u32,
    pub range: u32,
}

#[derive(Debug)]
pub struct YaraRule {
    pub name: String,
    pub min_fsize: u32,
    pub max_fsize: u32,
    pub strings: Vec<YaraString>,
    /// ClamAV-compatible logical expression over `0..strings.len()`
    pub clam_expr: String,
    /// Set on the first signature of a rule with a string that may match beyond YARA's match
    /// limit (see module docs).
    pub long_match: bool,
}

/// Why a rule found in a YARA file was not turned into a [`YaraRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// The rule could not be delimited or does not follow YARA's rule syntax.
    Malformed,
    /// `private` rules are never reported by YARA; they only feed other rules' conditions.
    Private,
    /// The file has a `global` rule, which restricts every rule in it; not supported.
    Global,
    /// Valid YARA that uses features outside the supported subset.
    Unsupported,
    /// An alternative of the condition needs only `filesize` tests and no string, so it would
    /// match every such file; a signature needs a string.
    NoStringTerm,
    /// The condition can never be true.
    NeverMatches,
    /// The condition uses a YARA module.
    Module(&'static str),
    /// The condition has a `for` loop.
    ForLoop,
    /// `#a` on a regular expression: YARA counts overlapping matches.
    RegexCount,
    /// A string modifier outside the supported subset.
    Modifier(&'static str),
    /// A `fullword` regular expression that can match in more than one way at a start.
    RegexFullword,
    /// A `wide` regular expression with `\b` / `\B`, characters outside ASCII, syntax the
    /// widening does not understand, or a wide form that may match beyond YARA's match limit.
    RegexWide,
}

impl SkipReason {
    pub fn label(self) -> String {
        match self {
            SkipReason::Malformed => "malformed rule".into(),
            SkipReason::Private => "private rule (not reported by YARA)".into(),
            SkipReason::Global => "global rule in file (unsupported)".into(),
            SkipReason::Unsupported => "unsupported syntax".into(),
            SkipReason::NoStringTerm => "condition can match without any string (cannot be expressed)".into(),
            SkipReason::NeverMatches => "condition never matches".into(),
            SkipReason::Module(m) => format!("uses the {m} module (not available)"),
            SkipReason::ForLoop => "for loop (not available)".into(),
            SkipReason::RegexCount => "#a on a regular expression (YARA counts overlapping matches)".into(),
            SkipReason::Modifier(m) => format!("string modifier {m} (unsupported)"),
            SkipReason::RegexFullword => "fullword regular expression that can match with different lengths at one offset".into(),
            SkipReason::RegexWide => "wide regular expression with \\b, non-ASCII characters, unparsed syntax or matches beyond 4096 bytes".into(),
        }
    }
}

/// Conditions longer or more deeply nested than this are rejected. This bounds the recursive
/// expression parser and evaluator downstream; the lowered expression must also stay well
/// below the 64 KiB of expression code a signature can hold (`N of` expands to N terms).
/// Real rule sets stay far below these (YARA-Forge: depth 7, longest expression 536 bytes).
const MAX_COND_TOKENS: usize = 4096;
const MAX_COND_DEPTH: usize = 32;
const MAX_EXPR_LEN: usize = 4096;
/// Most strings one signature may have (the engine's limit), positioned ones included.
const MAX_STRINGS: usize = 64;
/// Most bytes the `xor` strings of one file may expand to (all keys of all forms); the core rule
/// set needs about 1 MiB.
const MAX_XOR_BYTES: usize = 16 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// Identifier or keyword.
    Ident,
    /// `$id`, `$id*`, `$`, `$*`.
    StrId,
    /// `#id`, `@id`, `!id`.
    StrRef,
    Number,
    /// `"..."`, quotes included.
    Text,
    /// `/.../is`, flags included; `aux` is the index of the closing slash.
    Regex,
    /// `{ ... }`, braces included (only lexed inside rule bodies).
    Hex,
    Punct,
}

#[derive(Clone, Copy, Debug)]
struct Tok {
    kind: Kind,
    st: usize,
    en: usize,
    aux: usize,
}

/// The token starting at `at` is unterminated or invalid; scanning stopped at `reach`.
#[derive(Clone, Copy, Debug)]
struct LexErr {
    at: usize,
    reach: usize,
}

struct Lexer<'a> {
    b: &'a [u8],
    /// Bytes scanned so far, including re-scans after errors (see `parse_yara_file`).
    work: usize,
    /// Offset from which no `*/` follows, once an unterminated block comment was seen.
    no_comment_end_from: usize,
    /// Bytes the `xor` strings of the rest of the file may expand to.
    xor_budget: std::cell::Cell<usize>,
}

impl<'a> Lexer<'a> {
    fn new(b: &'a [u8]) -> Self {
        Lexer { b, work: 0, no_comment_end_from: usize::MAX, xor_budget: std::cell::Cell::new(MAX_XOR_BYTES) }
    }

    fn bytes(&self, st: usize, en: usize) -> &'a [u8] {
        self.b.get(st..en).unwrap_or_default()
    }

    /// Token text; empty for the rare text string or regex that is not valid UTF-8.
    fn text(&self, t: Tok) -> &'a str {
        std::str::from_utf8(self.bytes(t.st, t.en)).unwrap_or_default()
    }

    fn is(&self, t: Tok, kind: Kind, s: &str) -> bool {
        t.kind == kind && self.text(t) == s
    }

    /// Next token at or after `p`, or `None` at end of input. Inside a rule body `{`
    /// starts a hex string; elsewhere it is punctuation.
    fn token(&mut self, p: usize, in_body: bool) -> Result<Option<Tok>, LexErr> {
        let r = self.token_inner(p, in_body);
        let reach = match &r {
            Ok(Some(t)) => t.en,
            Ok(None) => self.b.len(),
            Err(e) => e.reach,
        };
        self.work = self.work.saturating_add(reach.saturating_sub(p));
        r
    }

    fn token_inner(&mut self, p: usize, in_body: bool) -> Result<Option<Tok>, LexErr> {
        let b = self.b;
        let p = self.skip_trivia(p)?;
        let Some(&c) = b.get(p) else { return Ok(None) };
        let word_end = |mut q: usize| {
            while q < b.len() && (b[q].is_ascii_alphanumeric() || b[q] == b'_') {
                q += 1;
            }
            q
        };
        let tok = |kind, en| Ok(Some(Tok { kind, st: p, en, aux: 0 }));
        match c {
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => tok(Kind::Ident, word_end(p + 1)),
            b'0'..=b'9' => {
                let mut q = word_end(p + 1);
                // fractional part (`1.5`), but not the range operator (`0..10`)
                if b.get(q) == Some(&b'.') && b.get(q + 1).is_some_and(u8::is_ascii_digit) {
                    q = word_end(q + 1);
                }
                tok(Kind::Number, q)
            }
            b'$' => {
                let mut q = word_end(p + 1);
                if b.get(q) == Some(&b'*') {
                    q += 1;
                }
                tok(Kind::StrId, q)
            }
            b'#' | b'@' | b'!' if b.get(p + 1).is_some_and(|&n| n.is_ascii_alphanumeric() || n == b'_') => {
                tok(Kind::StrRef, word_end(p + 1))
            }
            b'"' => self.text_token(p),
            b'/' => self.regex_token(p),
            b'{' if in_body => self.hex_token(p),
            _ => {
                let n = match b.get(p..p + 2) {
                    Some(b"==" | b"!=" | b"<=" | b">=" | b"<<" | b">>" | b"..") => 2,
                    _ if b"(){}[],:=<>+-*\\%&|^~.".contains(&c) => 1,
                    _ => return Err(LexErr { at: p, reach: p + 1 }),
                };
                tok(Kind::Punct, p + n)
            }
        }
    }

    /// Skip whitespace, `// line` and `/* block */` comments.
    fn skip_trivia(&mut self, mut p: usize) -> Result<usize, LexErr> {
        let b = self.b;
        loop {
            while p < b.len() && b[p].is_ascii_whitespace() {
                p += 1;
            }
            if b.get(p) != Some(&b'/') {
                return Ok(p);
            }
            match b.get(p + 1) {
                Some(b'/') => {
                    p = memchr::memchr(b'\n', &b[p..]).map_or(b.len(), |k| p + k);
                }
                Some(b'*') => {
                    if p >= self.no_comment_end_from {
                        return Err(LexErr { at: p, reach: p + 2 });
                    }
                    match memchr::memmem::find(&b[p + 2..], b"*/") {
                        Some(k) => p += 2 + k + 2,
                        None => {
                            self.no_comment_end_from = p;
                            return Err(LexErr { at: p, reach: b.len() });
                        }
                    }
                }
                _ => return Ok(p),
            }
        }
    }

    /// `"..."` on one line with backslash escapes.
    fn text_token(&self, p: usize) -> Result<Option<Tok>, LexErr> {
        let b = self.b;
        let mut q = p + 1;
        while q < b.len() {
            match b[q] {
                b'"' => return Ok(Some(Tok { kind: Kind::Text, st: p, en: q + 1, aux: 0 })),
                b'\n' => break,
                b'\\' if b.get(q + 1).is_none_or(|&n| n == b'\n') => break,
                b'\\' => q += 2,
                _ => q += 1,
            }
        }
        Err(LexErr { at: p, reach: q.min(b.len()) })
    }

    /// `/.../` on one line with backslash escapes, `/` allowed inside `[...]`, then
    /// YARA's optional `i` and `s` flags in that order (anything after them is the next token).
    fn regex_token(&self, p: usize) -> Result<Option<Tok>, LexErr> {
        let b = self.b;
        let mut q = p + 1;
        let mut in_class = false;
        while q < b.len() {
            match b[q] {
                b'\n' => break,
                b'\\' if b.get(q + 1).is_none_or(|&n| n == b'\n') => break,
                b'\\' => {
                    q += 2;
                    continue;
                }
                b'[' if !in_class => {
                    in_class = true;
                    q += 1;
                    // `]` directly after `[` or `[^` is a literal, not the end of the class
                    if b.get(q) == Some(&b'^') {
                        q += 1;
                    }
                    if b.get(q) == Some(&b']') {
                        q += 1;
                    }
                    continue;
                }
                b']' if in_class => in_class = false,
                b'/' if !in_class => {
                    let close = q;
                    q += 1;
                    if b.get(q) == Some(&b'i') {
                        q += 1;
                    }
                    if b.get(q) == Some(&b's') {
                        q += 1;
                    }
                    return Ok(Some(Tok { kind: Kind::Regex, st: p, en: q, aux: close }));
                }
                _ => {}
            }
            q += 1;
        }
        Err(LexErr { at: p, reach: q.min(b.len()) })
    }

    /// `{ ... }` hex string: hex digits, `?`, `~`, jumps, alternatives, whitespace and comments.
    fn hex_token(&mut self, p: usize) -> Result<Option<Tok>, LexErr> {
        let b = self.b;
        let mut q = p + 1;
        while q < b.len() {
            let c = b[q];
            if c == b'}' {
                return Ok(Some(Tok { kind: Kind::Hex, st: p, en: q + 1, aux: 0 }));
            }
            if c == b'/' && matches!(b.get(q + 1), Some(b'/' | b'*')) {
                q = self.skip_trivia(q).map_err(|e| LexErr { at: p, reach: e.reach })?;
                continue;
            }
            if !(c.is_ascii_hexdigit() || c.is_ascii_whitespace() || b"?~[]-()|".contains(&c)) {
                break;
            }
            q += 1;
        }
        Err(LexErr { at: p, reach: q.min(b.len()) })
    }
}

/// Is the line starting at `ls` a rule header (`[private|global ...] rule <space>`)?
fn is_header_line(b: &[u8], ls: usize) -> bool {
    let mut p = ls;
    while p < b.len() && matches!(b[p], b' ' | b'\t') {
        p += 1;
    }
    // `private global rule` at most; the bound keeps a run of such lines linear
    for _ in 0..3 {
        let rest = &b[p.min(b.len())..];
        let word = rest.iter().take_while(|c| c.is_ascii_alphanumeric() || **c == b'_').count();
        if !rest.get(word).is_some_and(u8::is_ascii_whitespace) {
            return false;
        }
        match &rest[..word] {
            b"rule" => return true,
            b"private" | b"global" => {}
            _ => return false,
        }
        p += word;
        while p < b.len() && b[p].is_ascii_whitespace() {
            p += 1;
        }
    }
    false
}

/// Start of the first rule header line after the line containing `p`, or `b.len()`.
fn next_header_line(b: &[u8], p: usize) -> usize {
    let mut ls = p.min(b.len());
    loop {
        match memchr::memchr(b'\n', &b[ls..]) {
            Some(k) => ls += k + 1,
            None => return b.len(),
        }
        if is_header_line(b, ls) {
            return ls;
        }
    }
}

/// Rule header lines starting at or after `p`.
fn header_lines_from(b: &[u8], p: usize) -> usize {
    let mut n = 0;
    let mut ls = p.min(b.len());
    if ls > 0 && b[ls - 1] != b'\n' {
        ls = next_header_line(b, ls);
    }
    while ls < b.len() {
        if is_header_line(b, ls) {
            n += 1;
        }
        ls = next_header_line(b, ls);
    }
    n
}

enum RuleParse {
    /// `private` / `global` not followed by `rule`.
    NotARule,
    /// The rule whose `rule` keyword starts at `rule_kw` cannot be delimited.
    Broken { rule_kw: usize, global: bool },
    /// Delimited rule ending at `end`; `global` is set for a global rule.
    Done { end: usize, global: bool, result: Result<Vec<YaraRule>, SkipReason> },
}

/// Parse all supported rules from a `.yar`/`.yara` file. The input is raw bytes, as YARA
/// text strings and comments may hold any byte. Returns the lowered signatures (one or more
/// per rule, all with the rule's name) and one [`SkipReason`] per rule that was not lowered.
pub fn parse_yara_file(src: &[u8]) -> (Vec<YaraRule>, Vec<SkipReason>) {
    let b = src.strip_prefix(b"\xef\xbb\xbf").unwrap_or(src); // UTF-8 byte order mark
    let mut lx = Lexer::new(b);
    // Error recovery re-scans text from the next header line; this cap keeps crafted input
    // that forces repeated re-scans linear. Normal files stay close to 1x their size.
    let budget = b.len().saturating_mul(4).saturating_add(1 << 16);
    let mut rules = Vec::new();
    let mut lowered = 0usize;
    let mut skipped = Vec::new();
    let mut has_global = false;
    // the rules seen so far, for references from later ones
    let mut defs: HashMap<String, RuleDef> = HashMap::new();
    let mut pos = 0;
    loop {
        if lx.work > budget {
            let rest = header_lines_from(b, pos);
            skipped.resize(skipped.len() + rest, SkipReason::Malformed);
            break;
        }
        let t = match lx.token(pos, false) {
            Ok(Some(t)) => t,
            Ok(None) => break,
            Err(e) => {
                pos = next_header_line(b, e.at);
                continue;
            }
        };
        let word = if t.kind == Kind::Ident { lx.text(t) } else { "" };
        match word {
            "import" | "include" => match lx.token(t.en, false) {
                Ok(Some(s)) if s.kind == Kind::Text => pos = s.en,
                _ => pos = next_header_line(b, t.st),
            },
            "private" | "global" | "rule" => match parse_rule(&mut lx, t, &mut defs) {
                RuleParse::NotARule => pos = next_header_line(b, t.st),
                RuleParse::Broken { rule_kw, global } => {
                    has_global |= global;
                    skipped.push(SkipReason::Malformed);
                    pos = next_header_line(b, rule_kw);
                }
                RuleParse::Done { end, global, result } => {
                    has_global |= global;
                    match result {
                        Ok(sigs) => {
                            lowered += 1;
                            rules.extend(sigs);
                        }
                        Err(why) => skipped.push(why),
                    }
                    pos = end;
                }
            },
            // Anything else between rules is not YARA: resume at the next rule header.
            _ => pos = next_header_line(b, t.st),
        }
    }
    if has_global {
        // A global rule restricts every other rule in the file; loading them without it
        // would match more than YARA does.
        skipped.resize(skipped.len() + lowered, SkipReason::Global);
        rules.clear();
    }
    (rules, skipped)
}

/// Parse one rule whose first header keyword is `first`; record it in `defs`.
fn parse_rule(lx: &mut Lexer, first: Tok, defs: &mut HashMap<String, RuleDef>) -> RuleParse {
    let (mut private, mut global) = (false, false);
    let mut kw = first;
    loop {
        match lx.text(kw) {
            "rule" => break,
            "private" => private = true,
            "global" => global = true,
            _ => return RuleParse::NotARule,
        }
        match lx.token(kw.en, false) {
            Ok(Some(t)) if t.kind == Kind::Ident => kw = t,
            _ => return RuleParse::NotARule,
        }
    }
    let broken = RuleParse::Broken { rule_kw: kw.st, global };
    let name_tok = match lx.token(kw.en, false) {
        Ok(Some(t)) if t.kind == Kind::Ident && !is_rule_keyword(lx.text(t)) => t,
        _ => return broken,
    };
    let name = lx.text(name_tok);
    // Optional `: tag tag ...`, then `{`.
    let mut p = name_tok.en;
    let mut after_colon = false;
    loop {
        let Ok(Some(t)) = lx.token(p, false) else { return broken };
        p = t.en;
        if lx.is(t, Kind::Punct, "{") {
            break;
        } else if !after_colon && lx.is(t, Kind::Punct, ":") {
            after_colon = true;
        } else if !(after_colon && t.kind == Kind::Ident && !is_rule_keyword(lx.text(t))) {
            return broken;
        }
    }
    let mut toks = Vec::new();
    let end = loop {
        match lx.token(p, true) {
            Ok(Some(t)) if lx.is(t, Kind::Punct, "}") => break t.en,
            // A keyword that only appears outside rules: this rule was never closed.
            Ok(Some(t)) if t.kind == Kind::Ident && is_rule_keyword(lx.text(t)) => return broken,
            Ok(Some(t)) => {
                toks.push(t);
                p = t.en;
            }
            Ok(None) | Err(_) => return broken,
        }
    };
    let result = if global { Err(SkipReason::Global) } else { lower_rule(lx, name, &toks, private, defs) };
    RuleParse::Done { end, global, result }
}

/// Keywords that start a rule or a file-level statement and never occur inside a rule body.
fn is_rule_keyword(w: &str) -> bool {
    matches!(w, "rule" | "global" | "import" | "include")
}

/// Lower a delimited rule body (tokens between the braces) to its signatures, after recording it
/// in `defs` (a private rule only goes there).
fn lower_rule(lx: &Lexer, name: &str, toks: &[Tok], private: bool, defs: &mut HashMap<String, RuleDef>) -> Result<Vec<YaraRule>, SkipReason> {
    // Section headers `meta:`, `strings:`, `condition:`: each at most once, in this order,
    // `condition:` required. The names are keywords, so they cannot occur otherwise.
    const SECTIONS: [&str; 3] = ["meta", "strings", "condition"];
    let mut heads: Vec<(usize, usize)> = Vec::new(); // (section, token index)
    for (i, w) in toks.windows(2).enumerate() {
        if w[0].kind == Kind::Ident
            && lx.is(w[1], Kind::Punct, ":")
            && let Some(s) = SECTIONS.iter().position(|&n| n == lx.text(w[0]))
        {
            heads.push((s, i));
        }
    }
    let ordered = heads.windows(2).all(|w| w[0].0 < w[1].0);
    if heads.first().map(|h| h.1) != Some(0) || heads.last().map(|h| h.0) != Some(2) || !ordered {
        return Err(SkipReason::Malformed);
    }
    let mut strings_toks: &[Tok] = &[];
    let mut cond_toks: &[Tok] = &[];
    for (k, &(s, i)) in heads.iter().enumerate() {
        let end = heads.get(k + 1).map_or(toks.len(), |h| h.1);
        match s {
            1 => strings_toks = &toks[i + 2..end],
            2 => cond_toks = &toks[i + 2..end],
            _ => {}
        }
    }
    if cond_toks.is_empty() {
        return Err(SkipReason::Malformed);
    }

    let cond: Vec<&str> = cond_toks.iter().map(|&t| lx.text(t)).collect();
    // a module, loop or computed read in the condition is the reason that stays
    let (strings, long) = parse_strings(lx, strings_toks).map_err(|why| cond_blocker(&cond).unwrap_or(why))?;
    if cond_toks.len() > MAX_COND_TOKENS || strings.len() > MAX_STRINGS {
        return Err(SkipReason::Unsupported);
    }
    // YARA refuses a second rule of the same name: keep the first
    defs.entry(name.to_string()).or_insert_with(|| RuleDef {
        strings: strings.clone(),
        cond: cond.iter().map(|t| t.to_string()).collect(),
        long,
    });
    if private {
        return Err(SkipReason::Private);
    }
    let (sigs, strings, long_ref) = translate_condition(&cond, strings, defs)?;
    if strings.is_empty() || strings.len() > MAX_STRINGS {
        return Err(SkipReason::Unsupported);
    }
    Ok(sigs
        .into_iter()
        .enumerate()
        .map(|(k, (clam_expr, min_fsize, max_fsize))| YaraRule {
            name: format!("Yara.{name}"),
            min_fsize,
            max_fsize,
            strings: strings.clone(),
            clam_expr,
            long_match: k == 0 && (long || long_ref),
        })
        .collect())
}

/// Parse the `strings:` section: `$id = value modifiers...` repeated. Also returns whether a
/// string may match beyond YARA's match limit (see module docs).
fn parse_strings(lx: &Lexer, toks: &[Tok]) -> Result<(Vec<YaraString>, bool), SkipReason> {
    use SkipReason::{Malformed, Unsupported};
    let mut out = Vec::new();
    let mut long = false;
    let mut i = 0;
    while i < toks.len() {
        let id_tok = toks[i];
        let id = lx.text(id_tok);
        if id_tok.kind != Kind::StrId || id.ends_with('*') {
            return Err(Malformed);
        }
        if !toks.get(i + 1).is_some_and(|&t| lx.is(t, Kind::Punct, "=")) {
            return Err(Malformed);
        }
        let Some(&val) = toks.get(i + 2) else { return Err(Malformed) };
        i += 3;
        // anonymous strings (`$`) are told apart by a suffix no identifier has; `them` and `$*`
        // still name them
        let anon;
        let id = if id == "$" {
            anon = format!("$\u{1}{}", out.len());
            anon.as_str()
        } else {
            id
        };
        let (mut nocase, mut wide, mut ascii, mut fullword) = (false, false, false, false);
        let mut xor: Option<(u8, u8)> = None;
        // base64 / base64wide, and the alphabet
        let (mut b64, mut b64w, mut alphabet): (bool, bool, Option<Vec<u8>>) = (false, false, None);
        while let Some(&m) = toks.get(i).filter(|t| t.kind == Kind::Ident) {
            match lx.text(m) {
                "nocase" => nocase = true,
                "wide" => wide = true,
                "ascii" => ascii = true,
                "fullword" => fullword = true,
                "private" => {}
                "xor" => {
                    xor = Some((0, 255));
                    if toks.get(i + 1).is_some_and(|&t| lx.is(t, Kind::Punct, "(")) {
                        // `xor(k)` or `xor(lo-hi)`
                        let num = |k: usize| toks.get(i + k).and_then(|&t| parse_yara_size(lx.text(t)).ok()).and_then(|v| u8::try_from(v).ok());
                        let lo = num(2).ok_or(Malformed)?;
                        let (hi, close) = if toks.get(i + 3).is_some_and(|&t| lx.is(t, Kind::Punct, "-")) { (num(4).ok_or(Malformed)?, 5) } else { (lo, 3) };
                        if lo > hi || !toks.get(i + close).is_some_and(|&t| lx.is(t, Kind::Punct, ")")) {
                            return Err(Malformed);
                        }
                        xor = Some((lo, hi));
                        i += close;
                    }
                }
                w @ ("base64" | "base64wide") => {
                    if w == "base64" { b64 = true } else { b64w = true }
                    if toks.get(i + 1).is_some_and(|&t| lx.is(t, Kind::Punct, "(")) {
                        let a = toks.get(i + 2).filter(|t| t.kind == Kind::Text).ok_or(Malformed)?;
                        if !toks.get(i + 3).is_some_and(|&t| lx.is(t, Kind::Punct, ")")) {
                            return Err(Malformed);
                        }
                        let a = text_to_bytes(lx.bytes(a.st, a.en))?;
                        if a.len() != 64 || alphabet.as_ref().is_some_and(|b: &Vec<u8>| *b != a) {
                            return Err(Malformed);
                        }
                        alphabet = Some(a);
                        i += 3;
                    }
                }
                _ => return Err(Malformed),
            }
            i += 1;
        }
        if toks.get(i).is_some_and(|t| t.kind != Kind::StrId) {
            return Err(Malformed);
        }
        if b64 || b64w {
            // YARA refuses these on other strings or with these modifiers
            if val.kind != Kind::Text || nocase || fullword || xor.is_some() {
                return Err(Malformed);
            }
            let text = text_to_bytes(lx.bytes(val.st, val.en))?;
            let alphabet = alphabet.unwrap_or_else(|| b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".to_vec());
            let mut forms = Vec::new();
            if ascii || !wide {
                forms.push(text.clone());
            }
            if wide {
                forms.push(text.iter().flat_map(|&c| [c, 0]).collect());
            }
            for f in &forms {
                for perm in base64_permutations(f, &alphabet) {
                    if perm.is_empty() {
                        return Err(Unsupported);
                    }
                    let kind = YaraStringKind::Hex(perm.iter().map(|b| format!("{b:02x}")).collect());
                    out.push(YaraString { id: id.to_string(), kind, nocase: false, wide: b64w, ascii: b64, fullword: false, xor: None, offset: None });
                }
            }
            continue;
        }
        let kind = match val.kind {
            Kind::Text => YaraStringKind::Hex(text_to_hex(lx.bytes(val.st, val.en))?),
            Kind::Hex => {
                // YARA allows only `private` on hex strings
                if nocase || wide || ascii || fullword {
                    return Err(Malformed);
                }
                let body = lx.bytes(val.st + 1, val.en - 1);
                let clam = yara_hex_to_clam(body).map_err(|_| Unsupported)?;
                long |= hex_part_too_long(&clam);
                YaraStringKind::Hex(clam)
            }
            Kind::Regex => {
                // YARA refuses `xor` on regular expressions
                if xor.is_some() {
                    return Err(Malformed);
                }
                // The PCRE engines take UTF-8 patterns.
                let pat = std::str::from_utf8(lx.bytes(val.st + 1, val.aux)).map_err(|_| Unsupported)?;
                let mut flags = 0u8;
                for &c in lx.bytes(val.aux + 1, val.en) {
                    flags |= if c == b'i' { crate::db::PCRE_I } else { crate::db::PCRE_S };
                }
                if fullword && !regex_one_match(pat.as_bytes(), nocase || flags & crate::db::PCRE_I != 0) {
                    return Err(SkipReason::RegexFullword);
                }
                // one string per form: the expression, its wide form
                let mut forms = Vec::new();
                if !wide || ascii {
                    forms.push((pat.to_string(), false));
                }
                if wide {
                    // the exception for matches beyond YARA's limit does not extend to wide forms
                    let w = regex_wide(pat.as_bytes()).filter(|w| regex_max_len(w.as_bytes()).is_some_and(|n| n <= YARA_MATCH_LIMIT));
                    forms.push((w.ok_or(SkipReason::RegexWide)?, true));
                }
                // without `fullword` only presence counts (counts and offsets of a regular
                // expression are refused): one expression matching either form
                if forms.len() == 2 && !fullword {
                    let pat = format!("(?:{})|(?:{})", forms[0].0, forms[1].0);
                    forms = vec![(pat, false)];
                }
                for (pat, wide) in forms {
                    long |= regex_max_len(pat.as_bytes()).ok_or(Unsupported)? > YARA_MATCH_LIMIT;
                    out.push(YaraString { id: id.to_string(), kind: YaraStringKind::Regex { pat, flags }, nocase, wide, ascii: !wide, fullword, xor: None, offset: None });
                }
                continue;
            }
            _ => return Err(Malformed),
        };
        if let Some((lo, hi)) = xor {
            // YARA refuses `xor` on other strings and with `nocase`
            let YaraStringKind::Hex(h) = &kind else { return Err(Malformed) };
            if val.kind != Kind::Text || nocase {
                return Err(Malformed);
            }
            if fullword {
                return Err(SkipReason::Modifier("xor with fullword"));
            }
            // the bytes of all forms, against the file's budget
            let forms = usize::from(!wide || ascii) + usize::from(wide) * 2;
            let size = (usize::from(hi - lo) + 1) * forms * h.len() / 2;
            if size > lx.xor_budget.get() {
                return Err(Unsupported);
            }
            lx.xor_budget.set(lx.xor_budget.get() - size);
        }
        out.push(YaraString { id: id.to_string(), kind, nocase, wide, ascii, fullword, xor, offset: None });
    }
    Ok((out, long))
}

/// Decode a YARA text string literal (quotes included) into a ClamAV hex pattern.
fn text_to_hex(lit: &[u8]) -> Result<String, SkipReason> {
    Ok(text_to_bytes(lit)?.iter().map(|b| format!("{b:02x}")).collect())
}

/// Decode a YARA text string literal (quotes included); empty ones are malformed.
fn text_to_bytes(lit: &[u8]) -> Result<Vec<u8>, SkipReason> {
    let inner = lit.get(1..lit.len().saturating_sub(1)).unwrap_or(&[]);
    let mut out = Vec::with_capacity(inner.len());
    let mut i = 0;
    while i < inner.len() {
        let mut c = inner[i];
        i += 1;
        if c == b'\\' {
            let e = inner.get(i).copied().ok_or(SkipReason::Malformed)?;
            i += 1;
            c = match e {
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                b'\\' | b'"' => e,
                b'x' => {
                    let hi = inner.get(i).and_then(|&h| (h as char).to_digit(16));
                    let lo = inner.get(i + 1).and_then(|&h| (h as char).to_digit(16));
                    let (Some(hi), Some(lo)) = (hi, lo) else { return Err(SkipReason::Malformed) };
                    i += 2;
                    (hi * 16 + lo) as u8
                }
                _ => return Err(SkipReason::Malformed),
            };
        }
        out.push(c);
    }
    if out.is_empty() {
        return Err(SkipReason::Malformed);
    }
    Ok(out)
}

/// The three texts YARA searches for a `base64` string `s`: the encodings of `s` starting at
/// each byte position of a 3-byte group, without the leading and trailing characters that also
/// depend on the bytes around `s` (from the documentation's description and example).
fn base64_permutations(s: &[u8], alphabet: &[u8]) -> Vec<Vec<u8>> {
    (0..3usize)
        .map(|k| {
            let data: Vec<u8> = std::iter::repeat_n(0u8, k).chain(s.iter().copied()).collect();
            let bits = 8 * data.len();
            // characters 6j..6j+6 that lie within the data and not on the leading pad
            let (lead, end) = ([0, 2, 3][k], bits / 6);
            (lead..end)
                .map(|j| {
                    let v = (0..6).fold(0usize, |acc, b| {
                        let bit = 6 * j + b;
                        (acc << 1) | usize::from(data[bit / 8] >> (7 - bit % 8) & 1)
                    });
                    alphabet[v]
                })
                .collect()
        })
        .collect()
}

/// Convert a YARA hex string body (between the braces) to ClamAV hex syntax.
fn yara_hex_to_clam(b: &[u8]) -> Result<String> {
    let mut out = String::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c == b'/' && b.get(i + 1) == Some(&b'/') {
            i = memchr::memchr(b'\n', &b[i..]).map_or(b.len(), |k| i + k);
            continue;
        }
        if c == b'/' && b.get(i + 1) == Some(&b'*') {
            let k = memchr::memmem::find(&b[i + 2..], b"*/").ok_or_else(|| anyhow::anyhow!("unclosed comment"))?;
            i += 2 + k + 2;
            continue;
        }
        if c == b'[' {
            let end = memchr::memchr(b']', &b[i..]).ok_or_else(|| anyhow::anyhow!("unclosed jump"))? + i;
            let inner: String = b[i + 1..end].iter().filter(|c| !c.is_ascii_whitespace()).map(|&c| c as char).collect();
            if inner == "-" {
                out.push('*');
            } else {
                out.push('{');
                out.push_str(&inner);
                out.push('}');
            }
            i = end + 1;
            continue;
        }
        if c == b'~' {
            bail!("hex negation not supported");
        }
        out.push(c as char);
        i += 1;
    }
    Ok(out)
}

/// Longest match YARA reports for a regular expression or a hex string part that is not a plain
/// byte sequence (found by probing YARA 4.5: longer ones are missed or found depending on the atom
/// YARA picks).
const YARA_MATCH_LIMIT: u64 = 4096;
/// YARA matches the parts of a hex string between jumps longer than this separately.
const YARA_CHAIN_JUMP: u64 = 200;

/// Whether a hex string (ClamAV syntax from [`yara_hex_to_clam`]) has a part, between jumps that
/// YARA splits at, that is not a plain byte sequence and can match more than
/// [`YARA_MATCH_LIMIT`] bytes.
fn hex_part_too_long(clam: &str) -> bool {
    let b = clam.as_bytes();
    // the current part: its longest match and whether it is plain bytes; for each open `( | )`
    // group, the longest finished branch and the current one
    let (mut len, mut plain) = (0u64, true);
    let mut groups: Vec<(u64, u64)> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let add = match c {
            b'(' => {
                groups.push((0, 0));
                plain = false;
                i += 1;
                continue;
            }
            b'|' => {
                if let Some(g) = groups.last_mut() {
                    *g = (g.0.max(g.1), 0);
                }
                i += 1;
                continue;
            }
            b')' => {
                let Some((done, cur)) = groups.pop() else { return true };
                i += 1;
                done.max(cur)
            }
            b'*' | b'{' => {
                let end = if c == b'*' {
                    i
                } else {
                    match b[i..].iter().position(|&x| x == b'}') {
                        Some(k) => i + k,
                        None => return true,
                    }
                };
                // `{n}`, `{n-m}`, `{-m}`; `{n-}` and `*` are unbounded
                let hi = if c == b'*' { None } else { clam[i + 1..end].rsplit('-').next().and_then(|h| h.parse::<u64>().ok()) };
                i = end + 1;
                if groups.is_empty() && hi.is_none_or(|h| h > YARA_CHAIN_JUMP) {
                    // YARA matches the parts on either side of this jump separately
                    if !plain && len > YARA_MATCH_LIMIT {
                        return true;
                    }
                    (len, plain) = (0, true);
                    continue;
                }
                plain = false;
                hi.unwrap_or(u64::MAX / 4)
            }
            _ => {
                plain &= !b[i..(i + 2).min(b.len())].contains(&b'?');
                i += 2;
                1
            }
        };
        match groups.last_mut() {
            Some(g) => g.1 = g.1.saturating_add(add),
            None => len = len.saturating_add(add),
        }
    }
    !plain && len > YARA_MATCH_LIMIT
}

/// Longest match of a YARA regular expression in bytes (`u64::MAX` if unbounded); `None` if
/// not understood.
fn regex_max_len(p: &[u8]) -> Option<u64> {
    regex_len(p).map(|r| r.1)
}

/// Shortest and longest match of a YARA regular expression in bytes.
fn regex_len(p: &[u8]) -> Option<(u64, u64)> {
    let mut i = 0;
    let n = regex_alt(p, &mut i, 0)?;
    (i == p.len()).then_some(n)
}

/// `a|b|...` up to an unmatched `)` or the end: the shortest and the longest branch.
fn regex_alt(p: &[u8], i: &mut usize, depth: usize) -> Option<(u64, u64)> {
    if depth > MAX_COND_DEPTH {
        return None;
    }
    let mut best: Option<(u64, u64)> = None;
    loop {
        let (mut lo, mut hi) = (0u64, 0u64);
        while *i < p.len() && p[*i] != b'|' && p[*i] != b')' {
            let atom = match p[*i] {
                b'(' => {
                    *i += 1;
                    if p[*i..].starts_with(b"?:") {
                        *i += 2;
                    }
                    let n = regex_alt(p, i, depth + 1)?;
                    if p.get(*i) != Some(&b')') {
                        return None;
                    }
                    *i += 1;
                    n
                }
                b'[' => {
                    *i = class_end(p, *i)?;
                    (1, 1)
                }
                b'\\' => {
                    let e = *p.get(*i + 1)?;
                    *i += if e == b'x' { 4 } else { 2 };
                    let n = u64::from(!matches!(e, b'b' | b'B'));
                    (n, n)
                }
                b'^' | b'$' => {
                    *i += 1;
                    (0, 0)
                }
                b'*' | b'+' | b'?' | b'{' => return None,
                _ => {
                    *i += 1;
                    (1, 1)
                }
            };
            let (rlo, rhi) = quantifier(p, i)?;
            lo = lo.saturating_add(atom.0.saturating_mul(rlo));
            hi = hi.saturating_add(atom.1.saturating_mul(rhi));
        }
        best = Some(best.map_or((lo, hi), |(blo, bhi)| (blo.min(lo), bhi.max(hi))));
        if p.get(*i) == Some(&b'|') {
            *i += 1;
            continue;
        }
        return best;
    }
}

/// The end of the class `[...]` that starts at `i`.
fn class_end(p: &[u8], mut i: usize) -> Option<usize> {
    i += 1;
    if p.get(i) == Some(&b'^') {
        i += 1;
    }
    if p.get(i) == Some(&b']') {
        i += 1;
    }
    while i < p.len() && p[i] != b']' {
        i += if p[i] == b'\\' { 2 } else { 1 };
    }
    (i < p.len()).then_some(i + 1)
}

/// The quantifier at `i`, if any: `*`, `+`, `?`, `{n}`, `{n,}`, `{n,m}`, `{,m}`, each optionally
/// lazy; the fewest and most repetitions (`(1, 1)` without one).
fn quantifier(p: &[u8], i: &mut usize) -> Option<(u64, u64)> {
    let r = match p.get(*i) {
        Some(b'*') => (0, u64::MAX),
        Some(b'+') => (1, u64::MAX),
        Some(b'?') => (0, 1),
        Some(b'{') => {
            let end = *i + p[*i..].iter().position(|&c| c == b'}')?;
            let inner = std::str::from_utf8(&p[*i + 1..end]).ok()?;
            let num = |s: &str| if s.is_empty() { Some(0) } else { s.parse::<u64>().ok() };
            let r = match inner.split_once(',') {
                Some((lo, "")) => (num(lo)?, u64::MAX),
                Some((lo, hi)) => (num(lo)?, hi.parse::<u64>().ok()?),
                None => (inner.parse::<u64>().ok()?, inner.parse::<u64>().ok()?),
            };
            *i = end;
            r
        }
        _ => return Some((1, 1)),
    };
    *i += 1;
    if p.get(*i) == Some(&b'?') {
        *i += 1;
    }
    Some(r)
}

/// The wide form of a YARA regular expression: each character it matches followed by a NUL
/// byte, a quantifier repeating the two-byte character (probed with YARA 4.5: `.`, a class, `\s`,
/// `\w` and their kin each take one character, `^` and `$` stay the edges of the data). `None`
/// for `\b` / `\B`, characters outside ASCII and what the parser does not understand.
fn regex_wide(p: &[u8]) -> Option<String> {
    let mut i = 0;
    let mut out = String::with_capacity(4 * p.len());
    wide_alt(p, &mut i, &mut out, 0)?;
    (i == p.len()).then_some(out)
}

fn wide_alt(p: &[u8], i: &mut usize, out: &mut String, depth: usize) -> Option<()> {
    if depth > MAX_COND_DEPTH || !p.is_ascii() {
        return None;
    }
    while *i < p.len() && p[*i] != b')' {
        let st = *i;
        let char_atom = match p[*i] {
            b'|' | b'^' | b'$' => {
                *i += 1;
                out.push(p[st] as char);
                continue;
            }
            b'(' => {
                *i += 1;
                out.push('(');
                if p[*i..].starts_with(b"?:") {
                    *i += 2;
                    out.push_str("?:");
                }
                wide_alt(p, i, out, depth + 1)?;
                if p.get(*i) != Some(&b')') {
                    return None;
                }
                *i += 1;
                out.push(')');
                false
            }
            b'[' => {
                *i = class_end(p, *i)?;
                true
            }
            b'\\' => {
                let e = *p.get(*i + 1)?;
                if matches!(e, b'b' | b'B') {
                    return None;
                }
                *i += if e == b'x' { 4 } else { 2 };
                p.get(*i - 1)?;
                true
            }
            b'*' | b'+' | b'?' | b'{' => return None,
            _ => {
                *i += 1;
                true
            }
        };
        let atom = std::str::from_utf8(&p[st..*i]).ok()?;
        let q_st = *i;
        quantifier(p, i)?;
        let q = std::str::from_utf8(&p[q_st..*i]).ok()?;
        match (char_atom, q.is_empty()) {
            (true, true) => {
                out.push_str(atom);
                out.push_str("\\x00");
            }
            (true, false) => {
                out.push_str("(?:");
                out.push_str(atom);
                out.push_str("\\x00)");
                out.push_str(q);
            }
            (false, _) => out.push_str(q),
        }
    }
    Some(())
}

/// Most texts [`regex_words`] lists.
const MAX_REGEX_WORDS: usize = 1024;

/// The texts a YARA regular expression matches, when it is built from literal characters,
/// groups, alternatives and `?` / `{n,m}` (m at most 4); `None` otherwise or when there are
/// more than [`MAX_REGEX_WORDS`].
fn regex_words(p: &[u8], i: &mut usize, depth: usize) -> Option<Vec<Vec<u8>>> {
    if depth > MAX_COND_DEPTH {
        return None;
    }
    let mut all = Vec::new();
    loop {
        let mut cur: Vec<Vec<u8>> = vec![Vec::new()];
        while *i < p.len() && p[*i] != b'|' && p[*i] != b')' {
            let atom: Vec<Vec<u8>> = match p[*i] {
                b'(' => {
                    *i += 1;
                    if p[*i..].starts_with(b"?:") {
                        *i += 2;
                    }
                    let w = regex_words(p, i, depth + 1)?;
                    if p.get(*i) != Some(&b')') {
                        return None;
                    }
                    *i += 1;
                    w
                }
                b'\\' => {
                    let e = *p.get(*i + 1)?;
                    *i += 2;
                    let c = match e {
                        b'x' => {
                            let h = std::str::from_utf8(p.get(*i..*i + 2)?).ok()?;
                            *i += 2;
                            u8::from_str_radix(h, 16).ok()?
                        }
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        c if c.is_ascii_punctuation() => c,
                        _ => return None,
                    };
                    vec![vec![c]]
                }
                c if c.is_ascii_alphanumeric() || matches!(c, b' ' | b'-' | b'_' | b'/' | b',' | b':' | b';' | b'=' | b'@' | b'#' | b'%' | b'&' | b'!' | b'~' | b'\'' | b'"' | b'<' | b'>') => {
                    *i += 1;
                    vec![vec![c]]
                }
                _ => return None,
            };
            let (lo, hi) = quantifier(p, i)?;
            if hi > 4 {
                return None;
            }
            let mut next = Vec::new();
            for k in lo..=hi {
                // `cur` followed by k texts of `atom`
                let mut acc = cur.clone();
                for _ in 0..k {
                    acc = acc.iter().flat_map(|a| atom.iter().map(move |b| [a.as_slice(), b].concat())).collect();
                    if acc.len() > MAX_REGEX_WORDS {
                        return None;
                    }
                }
                next.extend(acc);
                if next.len() > MAX_REGEX_WORDS {
                    return None;
                }
            }
            cur = next;
        }
        all.extend(cur);
        if all.len() > MAX_REGEX_WORDS {
            return None;
        }
        if p.get(*i) == Some(&b'|') {
            *i += 1;
            continue;
        }
        return Some(all);
    }
}

/// Whether every start admits at most one match of a YARA regular expression: all its matches
/// have one length, or it matches a few texts none of which begins another (case folded with
/// `nocase`). YARA judges `fullword` on the one match it finds at a start, and which one that
/// is when several are possible follows its own matcher (probed with YARA 4.5).
fn regex_one_match(p: &[u8], nocase: bool) -> bool {
    if regex_len(p).is_some_and(|(lo, hi)| lo == hi) {
        return true;
    }
    let mut i = 0;
    let Some(mut words) = regex_words(p, &mut i, 0).filter(|_| i == p.len()) else { return false };
    if nocase {
        words.iter_mut().for_each(|w| w.make_ascii_lowercase());
    }
    words.sort();
    words.dedup();
    words.windows(2).all(|w| !w[1].starts_with(&w[0]))
}

fn parse_yara_size(s: &str) -> Result<u32> {
    let s = s.trim();
    if let Some(r) = s.strip_suffix("MB").or_else(|| s.strip_suffix("mb")) {
        Ok(r.trim().parse::<u32>()?.saturating_mul(1 << 20))
    } else if let Some(r) = s.strip_suffix("KB").or_else(|| s.strip_suffix("kb")) {
        Ok(r.trim().parse::<u32>()?.saturating_mul(1 << 10))
    } else if let Some(r) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Ok(u32::from_str_radix(r, 16)?)
    } else {
        Ok(s.parse::<u32>()?)
    }
}

/// A parsed YARA condition. [`nnf`] resolves `Not` and `Cmp`, leaving the other kinds.
#[derive(Clone, Debug)]
enum Cond {
    /// The number of matches of string `idx` is above (`>`), equal to (`=`) or below (`<`) `n`.
    Count(usize, u8, u32),
    /// At least `n` distinct strings of the set match (2 <= n < set size).
    Distinct(Vec<usize>, u32),
    /// `filesize` within `min..=max`.
    Size(u32, u32),
    And(Vec<Cond>),
    Or(Vec<Cond>),
    Not(Box<Cond>),
    /// A comparison YARA leaves undefined unless `def` holds (a read past the end of the data, a
    /// match that does not exist); where defined it is `pos`, and `neg` is its negation. YARA
    /// keeps an undefined value undefined under `not` and takes it as false in `and`, `or` and
    /// as the rule's result (probed with YARA 4.5), so `not` swaps `pos` and `neg` but keeps
    /// `def`, while a negated `and` / `or` sees the comparison as `def and pos`. The flags tell
    /// whether `pos` / `neg` imply `def` by themselves (a value anchored at the read's offset).
    Cmp { def: Box<Cond>, pos: Box<(Cond, bool)>, neg: Box<(Cond, bool)> },
    Const(bool),
}

fn and_of(v: Vec<Cond>) -> Cond {
    let mut out = Vec::with_capacity(v.len());
    for c in v {
        match c {
            Cond::Const(true) => {}
            Cond::Const(false) => return Cond::Const(false),
            Cond::And(inner) => out.extend(inner),
            c => out.push(c),
        }
    }
    match out.len() {
        0 => Cond::Const(true),
        1 => out.remove(0),
        _ => Cond::And(out),
    }
}

fn or_of(v: Vec<Cond>) -> Cond {
    let mut out = Vec::with_capacity(v.len());
    for c in v {
        match c {
            Cond::Const(false) => {}
            Cond::Const(true) => return Cond::Const(true),
            Cond::Or(inner) => out.extend(inner),
            c => out.push(c),
        }
    }
    match out.len() {
        0 => Cond::Const(false),
        1 => out.remove(0),
        _ => Cond::Or(out),
    }
}

/// `c`, negated when `neg`, with every `not` pushed down to the leaves and every comparison
/// resolved, simplified: only `Count`, `Distinct`, `Size`, `And`, `Or` and `Const` remain.
/// Recursion follows the condition's nesting, which the parser bounds.
fn nnf(c: Cond, neg: bool) -> Result<Cond> {
    Ok(match c {
        Cond::Count(i, op, n) if neg => match op {
            b'>' if n == u32::MAX => Cond::Const(true),
            b'>' => Cond::Count(i, b'<', n + 1),
            b'<' if n == 0 => Cond::Const(true),
            b'<' => Cond::Count(i, b'>', n - 1),
            _ if n == 0 => Cond::Count(i, b'>', 0),
            _ => Cond::Or(vec![Cond::Count(i, b'<', n), Cond::Count(i, b'>', n)]),
        },
        Cond::Distinct(set, n) if neg => {
            // at most n-1 of the set match: some set.len()-n+1 of them are all missing
            let groups = combinations(&set, set.len() + 1 - n as usize).ok_or_else(|| anyhow::anyhow!("negated N of too large"))?;
            or_of(groups.into_iter().map(|g| and_of(g.into_iter().map(|i| Cond::Count(i, b'=', 0)).collect())).collect())
        }
        Cond::Size(lo, hi) if neg => {
            let mut v = Vec::new();
            if lo > 0 {
                v.push(Cond::Size(0, lo - 1));
            }
            if hi < u32::MAX {
                v.push(Cond::Size(hi + 1, u32::MAX));
            }
            or_of(v)
        }
        Cond::Const(b) => Cond::Const(b != neg),
        Cond::Not(x) => nnf(*x, !neg)?,
        Cond::And(v) => {
            let v = v.into_iter().map(|x| nnf(x, neg)).collect::<Result<Vec<_>>>()?;
            if neg { or_of(v) } else { and_of(v) }
        }
        Cond::Or(v) => {
            let v = v.into_iter().map(|x| nnf(x, neg)).collect::<Result<Vec<_>>>()?;
            if neg { and_of(v) } else { or_of(v) }
        }
        Cond::Cmp { def, pos, neg: n } => match (neg, pos.1) {
            (false, true) => nnf(pos.0, false)?,
            (false, false) => and_of(vec![nnf(*def, false)?, nnf(pos.0, false)?]),
            (true, true) => nnf(pos.0, true)?,
            (true, false) => or_of(vec![nnf(*def, true)?, nnf(n.0, false)?]),
        },
        leaf => leaf,
    })
}

/// The `k`-element subsets of `set`, or `None` when there are more than [`MAX_ALTERNATIVES`].
fn combinations(set: &[usize], k: usize) -> Option<Vec<Vec<usize>>> {
    let n = set.len();
    if k == 0 || k > n {
        return None;
    }
    let mut count = 1u64;
    for j in 0..k.min(n - k) as u64 {
        count = count * (n as u64 - j) / (j + 1);
        if count > MAX_ALTERNATIVES as u64 {
            return None;
        }
    }
    let mut out = Vec::new();
    let mut idx: Vec<usize> = (0..k).collect();
    loop {
        out.push(idx.iter().map(|&i| set[i]).collect());
        let Some(p) = (0..k).rev().find(|&p| idx[p] < n - k + p) else { return Some(out) };
        idx[p] += 1;
        for q in p + 1..k {
            idx[q] = idx[q - 1] + 1;
        }
    }
}

/// A rule of the file as other rules' conditions see it: its strings and condition tokens.
struct RuleDef {
    strings: Vec<YaraString>,
    cond: Vec<String>,
    long: bool,
}

/// How deeply rule references may nest.
const MAX_RULE_NESTING: usize = 8;

/// Integer reads `uintN(offset)` / `intN(offset)`: (width in bytes, big endian, signed).
fn int_read(t: &str) -> Option<(u32, bool, bool)> {
    let (signed, rest) = match t.strip_prefix('u') {
        Some(r) => (false, r),
        None => (true, t),
    };
    let rest = rest.strip_prefix("int")?;
    let (bits, be) = match rest.strip_suffix("be") {
        Some(b) => (b, true),
        None => (rest, false),
    };
    let w = match bits {
        "8" => 1,
        "16" => 2,
        "32" => 4,
        _ => return None,
    };
    Some((w, be, signed))
}

/// A bound of an `in (lo..hi)` range: an offset from the start, or `filesize - n`.
#[derive(Clone, Copy, PartialEq)]
enum Bound {
    Start(u32),
    End(u32),
}

/// An integer expression of a condition, as YARA computes it: 64-bit signed values, a read that
/// does not lie wholly within the data undefined, and so everything computed from it.
#[derive(Clone, Debug)]
enum IntExpr {
    Num(i64),
    Size,
    /// `uintN(offset)` / `intN(offset)`: width in bytes, big endian, signed.
    Read(u32, bool, bool, Box<IntExpr>),
    /// A binary operator (`db::IT_ADD` ...) and its operands.
    Op(u8, Box<IntExpr>, Box<IntExpr>),
    /// `-x` (`db::IT_NEG`) or `~x` (`db::IT_NOT`).
    Unary(u8, Box<IntExpr>),
    /// `pe.<prop>` integer/boolean property (`db::PE_PROP_*`).
    PeProp(u8),
    /// `pe.section_index("name")`.
    PeSecIdx(Vec<u8>),
    /// `pe.imports("dll" [, "func"])` (stored lowercase).
    PeImports(Vec<u8>, Vec<u8>),
    /// `pe.exports("func")` (stored exact case).
    PeExports(Vec<u8>),
    /// `dotnet.is_dotnet`.
    DotnetIs,
    /// `elf.<prop>` integer property (`db::ELF_PROP_*`).
    ElfProp(u8),
}

/// Binary integer operators by precedence, lowest first (YARA's `<<` / `>>` sit between `&` and
/// `+`; they are not supported).
const INT_OPS: [&[(&str, u8)]; 5] = [&[("|", IT_OR)], &[("^", IT_XOR)], &[("&", IT_AND)], &[("+", IT_ADD), ("-", IT_SUB)], &[("*", IT_MUL)]];
/// Most operators one integer expression may have; this bounds the recursion over it.
const MAX_INT_NODES: usize = 32;
/// Values an integer test may compute stay within this magnitude, so the engine's 64-bit
/// arithmetic never wraps (YARA's would not either). Object sizes stay below 2^48 bytes.
const INT_LIMIT: i128 = 1 << 62;

impl IntExpr {
    fn uses_module(&self) -> bool {
        match self {
            IntExpr::PeProp(_) | IntExpr::PeSecIdx(_) | IntExpr::PeImports(..) | IntExpr::PeExports(_) | IntExpr::DotnetIs | IntExpr::ElfProp(_) => true,
            IntExpr::Unary(_, x) | IntExpr::Read(.., x) => x.uses_module(),
            IntExpr::Op(_, a, b) => a.uses_module() || b.uses_module(),
            IntExpr::Num(_) | IntExpr::Size => false,
        }
    }

    fn requires_mz(&self) -> bool {
        matches!(self, IntExpr::PeProp(_) | IntExpr::PeSecIdx(_) | IntExpr::PeImports(..) | IntExpr::PeExports(_) | IntExpr::DotnetIs)
    }

    /// The range of values `self` can take, `None` when it could leave [`INT_LIMIT`] (bitwise
    /// operators are taken on non-negative operands only).
    fn range(&self) -> Option<(i128, i128)> {
        let r = match self {
            IntExpr::Num(v) => (i128::from(*v), i128::from(*v)),
            IntExpr::Size => (0, 1 << 48),
            IntExpr::PeProp(_) | IntExpr::ElfProp(_) => (0, i128::from(u32::MAX)),
            IntExpr::PeSecIdx(_) => (0, 96),
            IntExpr::PeImports(..) | IntExpr::PeExports(_) | IntExpr::DotnetIs => (0, 1),
            IntExpr::Read(w, _, signed, off) => {
                off.range()?;
                let bits = 8 * w;
                if *signed { (-(1i128 << (bits - 1)), (1i128 << (bits - 1)) - 1) } else { (0, (1i128 << bits) - 1) }
            }
            IntExpr::Unary(op, x) => {
                let (lo, hi) = x.range()?;
                if *op == IT_NEG { (-hi, -lo) } else { (-hi - 1, -lo - 1) }
            }
            IntExpr::Op(op, a, b) => {
                let ((al, ah), (bl, bh)) = (a.range()?, b.range()?);
                match *op {
                    IT_ADD => (al + bl, ah + bh),
                    IT_SUB => (al - bh, ah - bl),
                    IT_MUL => {
                        let p = [al * bl, al * bh, ah * bl, ah * bh];
                        (*p.iter().min()?, *p.iter().max()?)
                    }
                    _ if al < 0 || bl < 0 => return None,
                    IT_AND => (0, ah.min(bh)),
                    _ => (0, ((ah.max(bh) as u128 + 1).next_power_of_two() - 1) as i128),
                }
            }
        };
        (r.0 >= -INT_LIMIT && r.1 <= INT_LIMIT).then_some(r)
    }

    /// The stack depth the program of `self` needs.
    fn depth(&self) -> usize {
        match self {
            IntExpr::Num(_) | IntExpr::Size | IntExpr::PeProp(_) | IntExpr::PeSecIdx(_) | IntExpr::PeImports(..) | IntExpr::PeExports(_) | IntExpr::DotnetIs | IntExpr::ElfProp(_) => 1,
            IntExpr::Read(.., x) | IntExpr::Unary(_, x) => x.depth(),
            IntExpr::Op(_, a, b) => a.depth().max(b.depth() + 1),
        }
    }

    /// Append the program computing `self`.
    fn emit(&self, out: &mut Vec<u8>) {
        match self {
            IntExpr::Num(v) => {
                out.push(IT_NUM);
                out.extend_from_slice(&v.to_le_bytes());
            }
            IntExpr::Size => out.push(IT_SIZE),
            IntExpr::PeProp(p) => {
                out.push(IT_PE_PROP);
                out.push(*p);
            }
            IntExpr::PeSecIdx(name) => {
                out.push(IT_PE_SEC_IDX);
                out.push(name.len() as u8);
                out.extend_from_slice(name);
            }
            IntExpr::PeImports(dll, func) => {
                out.push(IT_PE_IMPORTS);
                out.push(dll.len() as u8);
                out.extend_from_slice(dll);
                out.push(func.len() as u8);
                out.extend_from_slice(func);
            }
            IntExpr::PeExports(func) => {
                out.push(IT_PE_EXPORTS);
                out.push(func.len() as u8);
                out.extend_from_slice(func);
            }
            IntExpr::DotnetIs => out.push(IT_DOTNET_IS),
            IntExpr::ElfProp(p) => {
                out.push(IT_ELF_PROP);
                out.push(*p);
            }
            IntExpr::Read(w, be, signed, off) => {
                off.emit(out);
                out.push(IT_READ);
                out.push(*w as u8 | if *be { IT_BE } else { 0 } | if *signed { IT_SIGNED } else { 0 });
            }
            IntExpr::Op(op, a, b) => {
                a.emit(out);
                b.emit(out);
                out.push(*op);
            }
            IntExpr::Unary(op, x) => {
                x.emit(out);
                out.push(*op);
            }
        }
    }
}

/// Recursive-descent parser for the supported condition subset, with YARA's precedence
/// (`not` over `and` over `or`). Recursion follows parentheses and rule references, which the
/// caller and [`MAX_RULE_NESTING`] bound.
struct CondParser<'a> {
    toks: Vec<&'a str>,
    i: usize,
    /// Every string of the signature: the rule's own, then those of the rules it uses and the
    /// positioned strings that `at`, `in`, `@a[i]` and integer reads become.
    all: Vec<YaraString>,
    /// The strings of the rule whose condition is being read (`them`, `$a*`, `$a`).
    scope: std::ops::Range<usize>,
    defs: &'a HashMap<String, RuleDef>,
    /// Rules already inlined, with their condition over `all`.
    inlined: HashMap<&'a str, Cond>,
    nesting: usize,
    /// Tokens read, rule references included.
    work: usize,
    /// A string of an inlined rule may match beyond YARA's match limit.
    long: bool,
    /// Why the condition cannot be translated, where more specific than "unsupported".
    reason: Option<SkipReason>,
    /// Nodes of the integer expression being read.
    int_nodes: usize,
}

impl<'a> CondParser<'a> {
    fn peek(&self) -> Option<&'a str> {
        self.toks.get(self.i).copied()
    }

    fn next(&mut self) -> Result<&'a str> {
        let t = self.toks.get(self.i).copied().ok_or_else(|| anyhow::anyhow!("unexpected end of condition"))?;
        self.i += 1;
        self.work += 1;
        if self.work > MAX_COND_TOKENS {
            bail!("condition too long");
        }
        Ok(t)
    }

    fn expect(&mut self, want: &str) -> Result<()> {
        let t = self.next()?;
        if t != want {
            bail!("expected {want:?}, found {t:?}");
        }
        Ok(())
    }

    fn number(&mut self) -> Result<u32> {
        parse_yara_size(self.next()?)
    }

    /// The entries of string `id` (several for a `base64` string, one per text searched).
    fn group(&self, id: &str) -> Result<Vec<usize>> {
        let g: Vec<usize> = self.scope.clone().filter(|&k| self.all[k].id == id).collect();
        if g.is_empty() {
            bail!("unknown {id}");
        }
        Ok(g)
    }

    /// The single entry of string `id`: counts and offsets of a `base64` string are not supported.
    fn find_id(&self, id: &str) -> Result<usize> {
        match self.group(id)?[..] {
            [k] => Ok(k),
            _ => bail!("count or offset of a base64 string"),
        }
    }

    /// The string `base` constrained to start at `off`, added once per signature.
    fn positioned(&mut self, base: YaraString, off: StrOffset) -> Result<usize> {
        let s = YaraString { id: String::new(), offset: Some(off), ..base };
        if let Some(k) = self.all.iter().position(|t| t.offset.is_some() && t.same_pattern(&s)) {
            return Ok(k);
        }
        if self.all.len() >= MAX_STRINGS {
            bail!("too many strings");
        }
        self.all.push(s);
        Ok(self.all.len() - 1)
    }

    /// String `idx` placed by `at` / `in`; only text and hex strings can be (the PCRE lowering
    /// takes no offset).
    fn placed(&mut self, idx: usize, off: StrOffset) -> Result<usize> {
        if !matches!(self.all[idx].kind, YaraStringKind::Hex(_)) {
            bail!("offset of a regular expression");
        }
        self.positioned(self.all[idx].clone(), off)
    }

    /// The strings `pat` names (`them`, `$a*`, `$a`), each as its entries.
    fn matching_groups(&self, pat: &str) -> Vec<Vec<usize>> {
        let mut out: Vec<Vec<usize>> = Vec::new();
        for k in self.scope.clone() {
            let id = &self.all[k].id;
            let hit = pat == "them" || pat.strip_suffix('*').map_or(id == pat, |p| id.starts_with(p));
            if !hit {
                continue;
            }
            match out.last_mut() {
                Some(g) if self.all[g[0]].id == *id => g.push(k),
                _ => out.push(vec![k]),
            }
        }
        out
    }

    /// `a or b or ...`, collapsing sibling `pe.imphash() == "..."` branches into one set test.
    fn or(&mut self) -> Result<Cond> {
        let mut v = Vec::new();
        let mut imphashes: Vec<[u8; 16]> = Vec::new();
        loop {
            if let Some(h) = self.try_standalone_imphash_eq() {
                imphashes.push(h);
            } else {
                v.push(self.and()?);
            }
            if self.peek() == Some("or") {
                self.i += 1;
            } else {
                break;
            }
        }
        if !imphashes.is_empty() {
            v.push(self.imphash_cond(&imphashes, false)?);
        }
        Ok(if v.len() == 1 { v.remove(0) } else { Cond::Or(v) })
    }

    /// If the next tokens are a standalone `pe.imphash() == "32hex"` branch (not followed by `and`),
    /// consume it and return the 16-byte MD5.
    fn try_standalone_imphash_eq(&mut self) -> Option<[u8; 16]> {
        let at = self.i;
        let t = self.toks.get(at..at + 7)?;
        if t[0] == "pe" && t[1] == "." && t[2] == "imphash" && t[3] == "(" && t[4] == ")" && t[5] == "==" {
            if self.toks.get(at + 7).copied() == Some("and") {
                return None;
            }
            if let Ok(h) = parse_quoted_md5(t[6]) {
                self.i = at + 7;
                self.work += 7;
                return Some(h);
            }
        }
        None
    }

    fn imphash_cond(&mut self, hashes: &[[u8; 16]], negated: bool) -> Result<Cond> {
        if hashes.len() > u16::MAX as usize {
            bail!("too many imphash values");
        }
        let make = |neg: u8| {
            let mut c = Vec::with_capacity(3 + hashes.len() * 16);
            c.push(IT_PE_IMPHASH);
            c.push(neg);
            c.extend_from_slice(&(hashes.len() as u16).to_le_bytes());
            for h in hashes {
                c.extend_from_slice(h);
            }
            c
        };
        let pos_t = self.test(make(u8::from(negated)))?;
        let neg_t = self.test(make(u8::from(!negated)))?;
        let pos = if !negated {
            and_of(vec![self.mz_anchor()?, Cond::Count(pos_t, b'>', 0)])
        } else {
            Cond::Count(pos_t, b'>', 0)
        };
        Ok(Cond::Cmp {
            def: Box::new(Cond::Const(true)),
            pos: Box::new((pos, true)),
            neg: Box::new((Cond::Count(neg_t, b'>', 0), true)),
        })
    }

    fn mz_anchor(&mut self) -> Result<Cond> {
        let base = YaraString {
            id: String::new(),
            kind: YaraStringKind::Hex("4d5a".into()),
            nocase: false,
            wide: false,
            ascii: false,
            fullword: false,
            xor: None,
            offset: None,
        };
        Ok(Cond::Count(self.positioned(base, StrOffset { from_end: false, a: 0, range: 0 })?, b'>', 0))
    }

    /// `a and b and ...`
    fn and(&mut self) -> Result<Cond> {
        let mut v = vec![self.unary()?];
        while self.peek() == Some("and") {
            self.i += 1;
            v.push(self.unary()?);
        }
        Ok(if v.len() == 1 { v.remove(0) } else { Cond::And(v) })
    }

    fn unary(&mut self) -> Result<Cond> {
        if self.peek() != Some("not") {
            return self.primary();
        }
        self.next()?;
        Ok(match self.unary()? {
            Cond::Cmp { def, pos, neg } => Cond::Cmp { def, pos: neg, neg: pos },
            c => Cond::Not(Box::new(c)),
        })
    }

    fn primary(&mut self) -> Result<Cond> {
        if let Some(c) = self.try_imphash_cmp()? {
            return Ok(c);
        }
        if let Some(c) = self.try_count_sum_cmp()? {
            return Ok(c);
        }
        let int_start = self.peek().is_some_and(|t| {
            matches!(t, "(" | "filesize" | "-" | "~" | "pe" | "dotnet" | "elf")
                || int_read(t).is_some()
                || t.starts_with(|c: char| c.is_ascii_digit())
        });
        if int_start && let Some(c) = self.try_int_cmp()? {
            return Ok(c);
        }
        let t = self.next()?;
        match t {
            "(" => {
                let c = self.or()?;
                self.expect(")")?;
                Ok(c)
            }
            "true" => Ok(Cond::Const(true)),
            "false" => Ok(Cond::Const(false)),
            "any" | "all" | "none" => {
                self.expect("of")?;
                let groups = self.of_target()?;
                Ok(match t {
                    "any" => or_of(groups.iter().map(|g| present(g)).collect()),
                    "all" => and_of(groups.iter().map(|g| present(g)).collect()),
                    _ => and_of(groups.into_iter().flatten().map(|i| Cond::Count(i, b'=', 0)).collect()),
                })
            }
            _ if t.bytes().all(|c| c.is_ascii_digit()) && self.peek() == Some("of") => {
                let n: u32 = t.parse()?;
                self.next()?;
                let groups = self.of_target()?;
                if n == 0 || n as usize > groups.len() {
                    bail!("invalid N of");
                }
                Ok(if n == 1 {
                    or_of(groups.iter().map(|g| present(g)).collect())
                } else if n as usize == groups.len() {
                    and_of(groups.iter().map(|g| present(g)).collect())
                } else if groups.iter().all(|g| g.len() == 1) {
                    Cond::Distinct(groups.into_iter().flatten().collect(), n)
                } else {
                    // a string of several entries counts once: some n of the strings all match
                    let sets = combinations(&(0..groups.len()).collect::<Vec<_>>(), n as usize).ok_or_else(|| anyhow::anyhow!("N of too large"))?;
                    or_of(sets.into_iter().map(|set| and_of(set.into_iter().map(|k| present(&groups[k])).collect())).collect())
                })
            }
            _ if t.starts_with('$') && t.len() > 1 && !t.ends_with('*') => {
                if !matches!(self.peek(), Some("at" | "in")) {
                    return Ok(present(&self.group(t)?));
                }
                let idx = self.find_id(t)?;
                match self.peek() {
                    Some("at") => {
                        self.next()?;
                        let a = self.number()?;
                        let k = self.placed(idx, StrOffset { from_end: false, a, range: 0 })?;
                        Ok(Cond::Count(k, b'>', 0))
                    }
                    Some("in") => {
                        self.next()?;
                        let k = self.in_range(idx)?;
                        Ok(Cond::Count(k, b'>', 0))
                    }
                    _ => Ok(Cond::Count(idx, b'>', 0)),
                }
            }
            _ if t.starts_with('#') && t.len() > 1 => {
                let mut idx = self.find_id(&format!("${}", &t[1..]))?;
                // YARA counts a regex match at every offset it starts at; the PCRE lowering
                // counts non-overlapping matches
                if matches!(self.all[idx].kind, YaraStringKind::Regex { .. }) {
                    self.reason = Some(SkipReason::RegexCount);
                    bail!("count of a regex string");
                }
                if self.peek() == Some("in") {
                    self.next()?;
                    idx = self.in_range(idx)?;
                }
                let op = self.next()?;
                let n = self.number()?;
                count_cmp(idx, op, n)
            }
            _ if t.starts_with('@') && t.len() > 1 => self.match_offset(t),
            _ if self.defs.contains_key(t) => self.rule_ref(t),
            other => bail!("unsupported yara condition token {other:?}"),
        }
    }

    /// The members of an `of` set: `them`, `$a*`, `($a, $b*, ...)`, each as its entries.
    fn of_target(&mut self) -> Result<Vec<Vec<usize>>> {
        let first = self.next()?;
        let idxs = if first == "(" {
            let mut idxs = Vec::new();
            loop {
                let t = self.next()?;
                if !t.starts_with('$') {
                    bail!("unsupported of set member {t:?}");
                }
                for g in self.matching_groups(t) {
                    if !idxs.contains(&g) {
                        idxs.push(g);
                    }
                }
                match self.next()? {
                    "," => {}
                    ")" => break,
                    t => bail!("unexpected {t:?} in of set"),
                }
            }
            idxs
        } else if first == "them" || first.starts_with('$') {
            self.matching_groups(first)
        } else {
            bail!("unsupported of target {first:?}");
        };
        if idxs.is_empty() {
            bail!("empty of set");
        }
        Ok(idxs)
    }

    /// `(lo..hi)` after `$a in` / `#a in`: string `idx` placed in the range (bounds inclusive,
    /// probed with YARA 4.5).
    fn in_range(&mut self, idx: usize) -> Result<usize> {
        self.expect("(")?;
        let lo = self.bound()?;
        self.expect("..")?;
        let hi = self.bound()?;
        self.expect(")")?;
        let off = match (lo, hi) {
            (Bound::Start(0), Bound::End(0)) => return Ok(idx),
            (Bound::Start(a), Bound::Start(b)) if a <= b => StrOffset { from_end: false, a, range: b - a },
            (Bound::Start(a), Bound::End(0)) => StrOffset { from_end: false, a, range: u32::MAX - a },
            (Bound::End(a), Bound::End(b)) if a >= b => StrOffset { from_end: true, a, range: a - b },
            _ => bail!("unsupported range"),
        };
        self.placed(idx, off)
    }

    fn bound(&mut self) -> Result<Bound> {
        if self.peek() != Some("filesize") {
            return Ok(Bound::Start(self.number()?));
        }
        self.next()?;
        if self.peek() != Some("-") {
            return Ok(Bound::End(0));
        }
        self.next()?;
        Ok(Bound::End(self.number()?))
    }

    /// `@a[i] op N` (`@a` is `@a[1]`), the offset of the i-th match, undefined when there are
    /// fewer than i matches: with the string placed in `0..=x`, `@a[i] < x+1` holds when at
    /// least i of its matches start there, `@a[i] == x` when it matches at x and i-1 times
    /// before.
    fn match_offset(&mut self, t: &str) -> Result<Cond> {
        let idx = self.find_id(&format!("${}", &t[1..]))?;
        let i = if self.peek() == Some("[") {
            self.next()?;
            let i = self.number()?;
            self.expect("]")?;
            i
        } else {
            1
        };
        let op = self.next()?;
        let x = self.number()?;
        if i == 0 {
            bail!("@a[0]");
        }
        // Counting matches by start needs a pattern of one length (the engine tells matches of
        // a pattern with variable gaps apart by their ends).
        if i > 1 && matches!(&self.all[idx].kind, YaraStringKind::Hex(h) if h.contains(['{', '*', '('])) {
            bail!("@a[i] of a pattern with variable length");
        }
        let start = |me: &mut Self, a: u32, range: u32| me.placed(idx, StrOffset { from_end: false, a, range });
        // at least i matches start in 0..=x
        let at_least = |me: &mut Self, x: u32| -> Result<Cond> { Ok(Cond::Count(start(me, 0, x)?, b'>', i - 1)) };
        let eq = |me: &mut Self, x: u32| -> Result<Cond> {
            let here = Cond::Count(start(me, x, 0)?, b'>', 0);
            Ok(if x == 0 {
                if i == 1 { here } else { Cond::Const(false) }
            } else {
                and_of(vec![here, Cond::Count(start(me, 0, x - 1)?, b'=', i - 1)])
            })
        };
        // (comparison where defined, whether it implies at least i matches)
        let (pos, implies) = match op {
            "==" => (eq(self, x)?, true),
            "!=" => (Cond::Not(Box::new(eq(self, x)?)), false),
            "<" if x == 0 => (Cond::Const(false), true),
            "<" => (at_least(self, x - 1)?, true),
            "<=" => (at_least(self, x)?, true),
            ">" => (Cond::Not(Box::new(at_least(self, x)?)), false),
            ">=" if x == 0 => (Cond::Const(true), false),
            ">=" => (Cond::Not(Box::new(at_least(self, x - 1)?)), false),
            _ => bail!("unsupported @a comparison {op:?}"),
        };
        let neg = (Cond::Not(Box::new(pos.clone())), !implies);
        Ok(Cond::Cmp { def: Box::new(Cond::Count(idx, b'>', i - 1)), pos: Box::new((pos, implies)), neg: Box::new(neg) })
    }

    /// `pe.imphash() == "32hex"` or `pe.imphash() != "32hex"`.
    fn try_imphash_cmp(&mut self) -> Result<Option<Cond>> {
        let at = self.i;
        let Some(t) = self.toks.get(at..at + 7) else { return Ok(None) };
        if t[0] == "pe" && t[1] == "." && t[2] == "imphash" && t[3] == "(" && t[4] == ")" && matches!(t[5], "==" | "!=") {
            let h = parse_quoted_md5(t[6]).map_err(|e| {
                self.reason = Some(SkipReason::Module("pe"));
                e
            })?;
            self.i = at + 7;
            self.work += 7;
            return self.imphash_cond(&[h], t[5] == "!=").map(Some);
        }
        Ok(None)
    }

    /// `(#a + #b + ...) op N` (or `#a + #b + ... op N`) for small N (0 or 1), e.g. HTML smuggling rules.
    fn try_count_sum_cmp(&mut self) -> Result<Option<Cond>> {
        let at = self.i;
        let parens = self.peek() == Some("(");
        if parens {
            if !self.toks.get(at + 1).is_some_and(|t| t.starts_with('#') && t.len() > 1) {
                return Ok(None);
            }
            self.i += 1;
        } else if !self.peek().is_some_and(|t| t.starts_with('#') && t.len() > 1) {
            return Ok(None);
        }
        let mut idxs = Vec::new();
        loop {
            let Ok(tok) = self.next() else {
                self.i = at;
                return Ok(None);
            };
            if !tok.starts_with('#') || tok.len() <= 1 {
                self.i = at;
                return Ok(None);
            }
            let Ok(idx) = self.find_id(&format!("${}", &tok[1..])) else {
                self.i = at;
                return Ok(None);
            };
            if matches!(self.all[idx].kind, YaraStringKind::Regex { .. }) {
                self.reason = Some(SkipReason::RegexCount);
                bail!("count of a regex string");
            }
            idxs.push(idx);
            if self.peek() == Some("+") {
                self.next()?;
            } else {
                break;
            }
        }
        if idxs.len() < 2 {
            self.i = at;
            return Ok(None);
        }
        if parens {
            if self.peek() != Some(")") {
                self.i = at;
                return Ok(None);
            }
            self.next()?;
        }
        let Some(op) = self.peek().filter(|t| matches!(*t, "==" | "!=" | "<" | "<=" | ">" | ">=")) else {
            self.i = at;
            return Ok(None);
        };
        self.next()?;
        let n = self.number()?;
        let eq0 = |xs: &[usize]| and_of(xs.iter().map(|&i| Cond::Count(i, b'=', 0)).collect());
        let gt0 = |xs: &[usize]| or_of(xs.iter().map(|&i| Cond::Count(i, b'>', 0)).collect());
        let eq1 = |xs: &[usize]| -> Result<Cond> {
            if xs.len() > 12 {
                bail!("count sum too wide");
            }
            let mut alts = Vec::with_capacity(xs.len());
            for (j, &target) in xs.iter().enumerate() {
                let mut terms = Vec::with_capacity(xs.len());
                terms.push(Cond::Count(target, b'=', 1));
                for (k, &other) in xs.iter().enumerate() {
                    if k != j {
                        terms.push(Cond::Count(other, b'=', 0));
                    }
                }
                alts.push(and_of(terms));
            }
            Ok(or_of(alts))
        };
        let c = match (op, n) {
            ("==", 0) | ("<=", 0) => eq0(&idxs),
            ("<", 0) => Cond::Const(false),
            (">=", 0) => Cond::Const(true),
            ("!=", 0) | (">", 0) | (">=", 1) => gt0(&idxs),
            ("<", 1) => eq0(&idxs),
            ("==", 1) => eq1(&idxs)?,
            ("!=", 1) => Cond::Not(Box::new(eq1(&idxs)?)),
            ("<=", 1) | ("<", 2) => or_of(vec![eq0(&idxs), eq1(&idxs)?]),
            (">", 1) | (">=", 2) => Cond::Not(Box::new(or_of(vec![eq0(&idxs), eq1(&idxs)?]))),
            _ => bail!("unsupported count sum comparison {op} {n}"),
        };
        Ok(Some(c))
    }

    /// `lhs op rhs` over integers (reads of the data, `filesize`, `pe.*`/`elf.*`/`dotnet.*`,
    /// numbers and arithmetic), or a standalone boolean module expression (`pe.is_pe`,
    /// `pe.imports(...)`, `pe.characteristics & pe.DLL`, `dotnet.is_dotnet`, etc.).
    fn try_int_cmp(&mut self) -> Result<Option<Cond>> {
        let at = self.i;
        self.int_nodes = 0;
        let saved_reason = self.reason;
        let lhs = self.int_expr(0);
        let op = self.peek().filter(|t| matches!(*t, "==" | "!=" | "<" | "<=" | ">" | ">="));
        match (lhs, op) {
            (Ok(lhs), Some(op)) => {
                self.next()?;
                let rhs = self.int_expr(0)?;
                self.int_cmp(lhs, op, rhs).map(Some)
            }
            (Ok(lhs), None) if lhs.uses_module() && matches!(self.peek(), None | Some("and" | "or" | ")")) => {
                self.int_cmp(lhs, "!=", IntExpr::Num(0)).map(Some)
            }
            (Err(e), _) if matches!(self.reason, Some(SkipReason::Module(_))) && matches!(self.toks.get(at).copied(), Some("pe" | "dotnet" | "elf")) => {
                Err(e)
            }
            _ => {
                self.i = at;
                self.reason = saved_reason;
                Ok(None)
            }
        }
    }

    /// An integer expression from operator level `level` of [`INT_OPS`] down, with YARA's
    /// precedence (shifts, `\` and `%` are not supported).
    fn int_expr(&mut self, level: usize) -> Result<IntExpr> {
        let Some(ops) = INT_OPS.get(level) else { return self.int_unary() };
        let mut e = self.int_expr(level + 1)?;
        while let Some(&(_, op)) = self.peek().and_then(|t| ops.iter().find(|o| o.0 == t)) {
            self.next()?;
            let rhs = self.int_expr(level + 1)?;
            e = self.int_node(IntExpr::Op(op, Box::new(e), Box::new(rhs)))?;
        }
        if matches!(self.peek(), Some("<<" | ">>" | "\\" | "%")) {
            bail!("unsupported integer operator");
        }
        Ok(e)
    }

    fn int_unary(&mut self) -> Result<IntExpr> {
        let mut ops = Vec::new();
        while let Some(op) = self.peek().and_then(|t| [("-", IT_NEG), ("~", IT_NOT)].iter().find(|o| o.0 == t).map(|o| o.1)) {
            self.next()?;
            ops.push(op);
        }
        let mut e = match self.next()? {
            "(" => {
                let e = self.int_expr(0)?;
                self.expect(")")?;
                e
            }
            "filesize" => IntExpr::Size,
            "pe" if self.peek() == Some(".") => self.parse_pe_expr()?,
            "dotnet" if self.peek() == Some(".") => self.parse_dotnet_expr()?,
            "elf" if self.peek() == Some(".") => self.parse_elf_expr()?,
            t => match int_read(t) {
                Some((w, be, signed)) => {
                    self.expect("(")?;
                    let off = self.int_expr(0)?;
                    self.expect(")")?;
                    IntExpr::Read(w, be, signed, Box::new(off))
                }
                None => IntExpr::Num(i64::from(parse_yara_size(t)?)),
            },
        };
        for op in ops.into_iter().rev() {
            e = self.int_node(IntExpr::Unary(op, Box::new(e)))?;
        }
        Ok(e)
    }

    fn parse_pe_expr(&mut self) -> Result<IntExpr> {
        self.expect(".")?;
        let field = self.next()?;
        let mod_err = |me: &mut Self, msg: &str| -> anyhow::Error {
            me.reason = Some(SkipReason::Module("pe"));
            anyhow::anyhow!("unsupported pe.{msg}")
        };
        match field {
            "is_pe" => Ok(IntExpr::PeProp(PE_PROP_IS_PE)),
            "is_dll" => {
                self.expect("(")?;
                self.expect(")")?;
                Ok(IntExpr::PeProp(PE_PROP_IS_DLL))
            }
            "is_32bit" => {
                self.expect("(")?;
                self.expect(")")?;
                Ok(IntExpr::PeProp(PE_PROP_IS_32))
            }
            "is_64bit" => {
                self.expect("(")?;
                self.expect(")")?;
                Ok(IntExpr::PeProp(PE_PROP_IS_64))
            }
            "number_of_sections" => Ok(IntExpr::PeProp(PE_PROP_NUM_SECTIONS)),
            "number_of_exports" => Ok(IntExpr::PeProp(PE_PROP_NUM_EXPORTS)),
            "number_of_signatures" => Ok(IntExpr::PeProp(PE_PROP_NUM_SIGS)),
            "characteristics" => Ok(IntExpr::PeProp(PE_PROP_CHARS)),
            "timestamp" => Ok(IntExpr::PeProp(PE_PROP_TIMESTAMP)),
            "machine" => Ok(IntExpr::PeProp(PE_PROP_MACHINE)),
            "subsystem" => Ok(IntExpr::PeProp(PE_PROP_SUBSYSTEM)),
            "section_index" => {
                self.expect("(")?;
                let arg = self.next()?;
                let name = parse_quoted_bytes(arg).map_err(|_| mod_err(self, "section_index"))?;
                if name.len() > 255 {
                    return Err(mod_err(self, "section_index"));
                }
                self.expect(")")?;
                Ok(IntExpr::PeSecIdx(name))
            }
            "imports" => {
                self.expect("(")?;
                let mut dll = parse_quoted_bytes(self.next()?).map_err(|_| mod_err(self, "imports"))?;
                dll.make_ascii_lowercase();
                let mut func = Vec::new();
                if self.peek() == Some(",") {
                    self.next()?;
                    func = parse_quoted_bytes(self.next()?).map_err(|_| mod_err(self, "imports"))?;
                    func.make_ascii_lowercase();
                }
                if dll.len() > 255 || func.len() > 255 {
                    return Err(mod_err(self, "imports"));
                }
                self.expect(")")?;
                Ok(IntExpr::PeImports(dll, func))
            }
            "exports" => {
                self.expect("(")?;
                let func = parse_quoted_bytes(self.next()?).map_err(|_| mod_err(self, "exports"))?;
                if func.len() > 255 {
                    return Err(mod_err(self, "exports"));
                }
                self.expect(")")?;
                Ok(IntExpr::PeExports(func))
            }
            "DLL" => Ok(IntExpr::Num(0x2000)),
            "EXECUTABLE_IMAGE" => Ok(IntExpr::Num(0x0002)),
            "RELOCS_STRIPPED" => Ok(IntExpr::Num(0x0001)),
            "LARGE_ADDRESS_AWARE" => Ok(IntExpr::Num(0x0020)),
            "MACHINE_32BIT" | "FILE_32BIT_MACHINE" => Ok(IntExpr::Num(0x0100)),
            "SYSTEM" => Ok(IntExpr::Num(0x1000)),
            "MACHINE_I386" => Ok(IntExpr::Num(0x014c)),
            "MACHINE_AMD64" => Ok(IntExpr::Num(0x8664)),
            "MACHINE_ARM" => Ok(IntExpr::Num(0x01c0)),
            "MACHINE_ARM64" => Ok(IntExpr::Num(0xaa64)),
            "SUBSYSTEM_NATIVE" => Ok(IntExpr::Num(1)),
            "SUBSYSTEM_WINDOWS_GUI" => Ok(IntExpr::Num(2)),
            "SUBSYSTEM_WINDOWS_CUI" => Ok(IntExpr::Num(3)),
            "SECTION_MEM_EXECUTE" => Ok(IntExpr::Num(0x2000_0000)),
            "SECTION_MEM_READ" => Ok(IntExpr::Num(0x4000_0000)),
            "SECTION_MEM_WRITE" => Ok(IntExpr::Num(0x8000_0000)),
            other => Err(mod_err(self, other)),
        }
    }

    fn parse_dotnet_expr(&mut self) -> Result<IntExpr> {
        self.expect(".")?;
        match self.next()? {
            "is_dotnet" => Ok(IntExpr::DotnetIs),
            other => {
                self.reason = Some(SkipReason::Module("dotnet"));
                bail!("unsupported dotnet.{other}")
            }
        }
    }

    fn parse_elf_expr(&mut self) -> Result<IntExpr> {
        self.expect(".")?;
        match self.next()? {
            "type" => Ok(IntExpr::ElfProp(ELF_PROP_TYPE)),
            "machine" => Ok(IntExpr::ElfProp(ELF_PROP_MACHINE)),
            "number_of_sections" => Ok(IntExpr::ElfProp(ELF_PROP_NUM_SECTIONS)),
            "number_of_segments" => Ok(IntExpr::ElfProp(ELF_PROP_NUM_SEGMENTS)),
            "ET_NONE" => Ok(IntExpr::Num(0)),
            "ET_REL" => Ok(IntExpr::Num(1)),
            "ET_EXEC" => Ok(IntExpr::Num(2)),
            "ET_DYN" => Ok(IntExpr::Num(3)),
            "ET_CORE" => Ok(IntExpr::Num(4)),
            "EM_SPARC" => Ok(IntExpr::Num(2)),
            "EM_386" => Ok(IntExpr::Num(3)),
            "EM_MIPS" => Ok(IntExpr::Num(8)),
            "EM_PPC" => Ok(IntExpr::Num(20)),
            "EM_PPC64" => Ok(IntExpr::Num(21)),
            "EM_ARM" => Ok(IntExpr::Num(40)),
            "EM_SH" => Ok(IntExpr::Num(42)),
            "EM_X86_64" => Ok(IntExpr::Num(62)),
            "EM_AARCH64" => Ok(IntExpr::Num(183)),
            "EM_RISCV" => Ok(IntExpr::Num(243)),
            other => {
                self.reason = Some(SkipReason::Module("elf"));
                bail!("unsupported elf.{other}")
            }
        }
    }

    /// `e`, counted against [`MAX_INT_NODES`].
    fn int_node(&mut self, e: IntExpr) -> Result<IntExpr> {
        self.int_nodes += 1;
        if self.int_nodes > MAX_INT_NODES {
            bail!("integer expression too large");
        }
        Ok(e)
    }

    /// `lhs op rhs`. `filesize` compared with a number becomes a size range, and `uintN(N)
    /// [& mask] == value` (also `intN`, `...be`, `!=`) the value's bytes anchored at the offset,
    /// a mask leaving whole nibbles as wildcards (undefined when the data is shorter than offset
    /// + N/8 bytes). Any other comparison becomes an integer test the engine runs on the data.
    fn int_cmp(&mut self, lhs: IntExpr, op: &str, rhs: IntExpr) -> Result<Cond> {
        let (lhs, op, rhs) = match (&lhs, op) {
            (IntExpr::Num(_), _) if !matches!(rhs, IntExpr::Num(_)) => {
                let flipped = match op {
                    "<" => ">",
                    "<=" => ">=",
                    ">" => "<",
                    ">=" => "<=",
                    o => o,
                };
                (rhs, flipped, lhs)
            }
            _ => (lhs, op, rhs),
        };
        let num = match rhs {
            IntExpr::Num(v) => u32::try_from(v).ok(),
            _ => None,
        };
        if let (IntExpr::Size, Some(val)) = (&lhs, num) {
            return Ok(match op {
                "<" if val == 0 => Cond::Const(false),
                "<" => Cond::Size(0, val - 1),
                "<=" => Cond::Size(0, val),
                ">" if val == u32::MAX => Cond::Const(false),
                ">" => Cond::Size(val + 1, u32::MAX),
                ">=" => Cond::Size(val, u32::MAX),
                "==" => Cond::Size(val, val),
                _ => Cond::Not(Box::new(Cond::Size(val, val))),
            });
        }
        if let (IntExpr::Num(v), "==" | "!=") = (&rhs, op) {
            let (read, mask) = match &lhs {
                IntExpr::Op(IT_AND, r, m) => match **m {
                    IntExpr::Num(m) => (&**r, u64::try_from(m).ok()),
                    _ => (&lhs, None),
                },
                r => (r, Some(u64::MAX)),
            };
            if let (IntExpr::Read(w, be, signed, off), Some(mask)) = (read, mask)
                && let IntExpr::Num(off) = **off
                && let Ok(off) = u32::try_from(off)
                && (mask == u64::MAX || !signed)
                && let Some(c) = self.anchored_read(*w, *be, *signed, off, mask, op, *v)?
            {
                return Ok(c);
            }
        }
        if lhs.range().is_none() || rhs.range().is_none() || lhs.depth().max(rhs.depth() + 1) > IT_STACK {
            bail!("integer expression out of range");
        }
        let code = |op: &str| {
            let mut c = Vec::new();
            lhs.emit(&mut c);
            rhs.emit(&mut c);
            c.push(match op {
                "==" => IT_EQ,
                "!=" => IT_NE,
                "<" => IT_LT,
                "<=" => IT_LE,
                ">" => IT_GT,
                _ => IT_GE,
            });
            c
        };
        let negated = match op {
            "==" => "!=",
            "!=" => "==",
            "<" => ">=",
            "<=" => ">",
            ">" => "<=",
            _ => "<",
        };
        let (pos, neg) = (self.test(code(op))?, self.test(code(negated))?);
        let pos_cond = if lhs.requires_mz() && matches!((op, &rhs), ("!=", IntExpr::Num(0)) | (">", IntExpr::Num(0)) | (">=", IntExpr::Num(0)) | ("==", IntExpr::Num(1))) {
            and_of(vec![self.mz_anchor()?, Cond::Count(pos, b'>', 0)])
        } else {
            Cond::Count(pos, b'>', 0)
        };
        // a test holds only where the comparison is defined, so `def` is never needed
        Ok(Cond::Cmp {
            def: Box::new(Cond::Const(true)),
            pos: Box::new((pos_cond, true)),
            neg: Box::new((Cond::Count(neg, b'>', 0), true)),
        })
    }

    /// The integer test `code`, added once per signature.
    fn test(&mut self, code: Vec<u8>) -> Result<usize> {
        let kind = YaraStringKind::Test(code);
        if let Some(k) = self.all.iter().position(|t| t.kind == kind) {
            return Ok(k);
        }
        if self.all.len() >= MAX_STRINGS {
            bail!("too many strings");
        }
        self.all.push(YaraString { id: String::new(), kind, nocase: false, wide: false, ascii: false, fullword: false, xor: None, offset: None });
        Ok(self.all.len() - 1)
    }

    /// `uintN(off) & mask op v` (`op` is `==` or `!=`) as the value's bytes anchored at `off`;
    /// `None` when the mask leaves part of a nibble.
    #[allow(clippy::too_many_arguments)]
    fn anchored_read(&mut self, w: u32, be: bool, signed: bool, off: u32, mask: u64, op: &str, v: i64) -> Result<Option<Cond>> {
        let bits = 8 * w;
        let full = (1u64 << bits) - 1;
        let mask = mask & full;
        let (lo, hi) = if signed { (-(1i64 << (bits - 1)), (1i64 << (bits - 1)) - 1) } else { (0, full as i64) };
        let def = Cond::Size(off.checked_add(w).ok_or_else(|| anyhow::anyhow!("offset too large"))?, u32::MAX);
        let eq = if v < lo || v > hi || (v as u64 & full) & !mask != 0 {
            Cond::Const(false)
        } else {
            let val = v as u64 & full;
            let mut hex = String::with_capacity(2 * w as usize);
            for k in 0..w {
                let sh = 8 * if be { w - 1 - k } else { k };
                for nib_sh in [sh + 4, sh] {
                    match (mask >> nib_sh) & 15 {
                        15 => hex.push(char::from_digit(((val >> nib_sh) & 15) as u32, 16).expect("nibble")),
                        0 => hex.push('?'),
                        _ => return Ok(None),
                    }
                }
            }
            if hex.bytes().all(|c| c == b'?') {
                Cond::Const(true)
            } else {
                let base = YaraString {
                    id: String::new(),
                    kind: YaraStringKind::Hex(hex),
                    nocase: false,
                    wide: false,
                    ascii: false,
                    fullword: false,
                    xor: None,
                    offset: None,
                };
                Cond::Count(self.positioned(base, StrOffset { from_end: false, a: off, range: 0 })?, b'>', 0)
            }
        };
        // the anchored value implies the data is long enough
        let ne = (Cond::Not(Box::new(eq.clone())), false);
        let implies = !matches!(eq, Cond::Const(true));
        let eq = (eq, implies);
        let (pos, neg) = if op == "==" { (eq, ne) } else { (ne, eq) };
        Ok(Some(Cond::Cmp { def: Box::new(def), pos: Box::new(pos), neg: Box::new(neg) }))
    }

    /// A reference to an earlier rule of the file (private ones included): its condition, over
    /// its own strings, which join this signature's.
    fn rule_ref(&mut self, name: &'a str) -> Result<Cond> {
        if let Some(c) = self.inlined.get(name) {
            return Ok(c.clone());
        }
        if self.nesting >= MAX_RULE_NESTING {
            bail!("rule references nested too deeply");
        }
        let def = &self.defs[name];
        let toks: Vec<&str> = def.cond.iter().map(String::as_str).collect();
        if let Some(why) = cond_blocker(&toks) {
            self.reason = Some(why);
            bail!("referenced rule {name} cannot be translated");
        }
        let st = self.all.len();
        if st + def.strings.len() > MAX_STRINGS {
            bail!("too many strings");
        }
        self.all.extend(def.strings.iter().cloned());
        self.long |= def.long;
        let toks = std::mem::replace(&mut self.toks, toks);
        let (i, scope) = (std::mem::replace(&mut self.i, 0), std::mem::replace(&mut self.scope, st..st + def.strings.len()));
        self.nesting += 1;
        let r = self.or();
        let done = self.i == self.toks.len();
        self.nesting -= 1;
        (self.toks, self.i, self.scope) = (toks, i, scope);
        let c = r?;
        if !done {
            bail!("trailing tokens in referenced rule {name}");
        }
        self.inlined.insert(name, c.clone());
        Ok(c)
    }
}

/// A string with entries `g` matches: one of them does.
fn present(g: &[usize]) -> Cond {
    or_of(g.iter().map(|&i| Cond::Count(i, b'>', 0)).collect())
}

/// `#a op n` for string `idx`.
fn count_cmp(idx: usize, op: &str, n: u32) -> Result<Cond> {
    Ok(match op {
        "==" => Cond::Count(idx, b'=', n),
        "!=" => Cond::Not(Box::new(Cond::Count(idx, b'=', n))),
        ">" => Cond::Count(idx, b'>', n),
        ">=" if n == 0 => Cond::Const(true),
        ">=" => Cond::Count(idx, b'>', n - 1),
        "<" if n == 0 => Cond::Const(false),
        "<" => Cond::Count(idx, b'<', n),
        "<=" if n == u32::MAX => Cond::Const(true),
        "<=" => Cond::Count(idx, b'<', n + 1),
        _ => bail!("unsupported count op {op}"),
    })
}

/// Lower `c` (from [`nnf`], holding no `filesize` test) to a ClamAV logical expression.
fn emit_cond(c: &Cond, out: &mut String) -> Result<(), SkipReason> {
    use std::fmt::Write;
    match c {
        Cond::Count(i, b'>', 0) => {
            let _ = write!(out, "{i}");
        }
        Cond::Count(i, op, n) => {
            let _ = write!(out, "({i}{}{n})", *op as char);
        }
        Cond::Distinct(set, n) => {
            let list = set.iter().map(|x| x.to_string()).collect::<Vec<_>>().join("|");
            // more than n-1 matches of at least n distinct strings
            let _ = write!(out, "(({list})>{},{n})", n - 1);
        }
        Cond::And(v) | Cond::Or(v) => {
            let and = matches!(c, Cond::And(_));
            for (k, op) in v.iter().enumerate() {
                if k > 0 {
                    out.push(if and { '&' } else { '|' });
                }
                // `&` and `|` bind equally in logical signatures (clamscan reads `0&1|2` as
                // `0&(1|2)`), so a nested list is grouped (`and` binds tighter in YARA)
                let group = matches!(op, Cond::And(_) | Cond::Or(_));
                if group {
                    out.push('(');
                }
                emit_cond(op, out)?;
                if group {
                    out.push(')');
                }
            }
        }
        Cond::Size(..) | Cond::Not(_) | Cond::Cmp { .. } | Cond::Const(_) => return Err(SkipReason::Unsupported),
    }
    Ok(())
}

/// Most signatures one rule may become (one per alternative with its own size range).
const MAX_ALTERNATIVES: usize = 16;

/// An alternative of a condition: `filesize` in `min..=max` and all of `terms`.
struct Alt {
    min: u32,
    max: u32,
    terms: Vec<Cond>,
}

fn has_tests(c: &Cond) -> bool {
    match c {
        Cond::Size(..) => true,
        Cond::And(v) | Cond::Or(v) => v.iter().any(has_tests),
        _ => false,
    }
}

/// Rewrite `c` (from [`nnf`]) as `or` of alternatives in which every `filesize` test is an `and`
/// term, so that it becomes the alternative's size range. Subconditions without such tests are
/// kept whole. The alternatives together match exactly what `c` matches.
fn alternatives(c: Cond) -> Result<Vec<Alt>, SkipReason> {
    let any = Alt { min: 0, max: u32::MAX, terms: Vec::new() };
    if !has_tests(&c) {
        return Ok(vec![Alt { terms: vec![c], ..any }]);
    }
    Ok(match c {
        Cond::Size(min, max) => vec![Alt { min, max, ..any }],
        Cond::Or(v) => {
            // Alternatives without tests stay one `or` term.
            let (tested, mut plain): (Vec<Cond>, Vec<Cond>) = v.into_iter().partition(has_tests);
            let mut out = Vec::new();
            if !plain.is_empty() {
                let term = if plain.len() == 1 { plain.remove(0) } else { Cond::Or(plain) };
                out.push(Alt { terms: vec![term], ..any });
            }
            for c in tested {
                out.extend(alternatives(c)?);
                if out.len() > MAX_ALTERNATIVES {
                    return Err(SkipReason::Unsupported);
                }
            }
            out
        }
        Cond::And(v) => {
            let mut acc = vec![any];
            for c in v {
                let alts = alternatives(c)?;
                if acc.len() * alts.len() > MAX_ALTERNATIVES {
                    return Err(SkipReason::Unsupported);
                }
                let mut next = Vec::with_capacity(acc.len() * alts.len());
                for a in &acc {
                    for b in &alts {
                        let mut terms = a.terms.clone();
                        terms.extend(b.terms.iter().cloned());
                        next.push(Alt { min: a.min.max(b.min), max: a.max.min(b.max), terms });
                    }
                }
                acc = next;
            }
            acc
        }
        term => vec![Alt { terms: vec![term], ..any }],
    })
}

/// A translated condition: `(expression, min size, max size)` signatures over the returned
/// strings (the rule's own, then those of referenced rules and positioned strings), and whether
/// a referenced rule has a string that may match beyond YARA's match limit.
type Signatures = (Vec<(String, u32, u32)>, Vec<YaraString>, bool);

/// Translate a condition over `strings`. `filesize` tests become the size range; a rule whose
/// size tests apply to only some `or` alternatives becomes one signature per alternative, and
/// together they match what the rule matches.
fn translate_condition(tokens: &[&str], strings: Vec<YaraString>, defs: &HashMap<String, RuleDef>) -> Result<Signatures, SkipReason> {
    if let Some(why) = cond_blocker(tokens) {
        return Err(why);
    }
    let mut depth = 0usize;
    for &t in tokens {
        if t == "(" {
            depth += 1;
            if depth > MAX_COND_DEPTH {
                return Err(SkipReason::Unsupported);
            }
        } else if t == ")" {
            depth = depth.saturating_sub(1);
        }
    }
    let n = strings.len();
    let mut p = CondParser {
        toks: tokens.to_vec(),
        i: 0,
        all: strings,
        scope: 0..n,
        defs,
        inlined: HashMap::new(),
        nesting: 0,
        work: 0,
        long: false,
        reason: None,
        int_nodes: 0,
    };
    let parsed = p.or();
    let unsupported = p.reason.unwrap_or(SkipReason::Unsupported);
    let cond = parsed.map_err(|_| unsupported)?;
    if p.i != p.toks.len() {
        return Err(SkipReason::Unsupported);
    }
    let cond = match nnf(cond, false).map_err(|_| SkipReason::Unsupported)? {
        Cond::Const(true) => return Err(SkipReason::NoStringTerm),
        Cond::Const(false) => return Err(SkipReason::NeverMatches),
        c => c,
    };
    // Alternatives with the same size range share one signature.
    let mut groups: Vec<((u32, u32), Vec<Cond>)> = Vec::new();
    for alt in alternatives(cond)? {
        if alt.min > alt.max {
            continue; // size range that no file has
        }
        let mut terms = alt.terms;
        let conj = match terms.len() {
            // True for every file in the range: no signature can express it.
            0 => return Err(SkipReason::NoStringTerm),
            1 => terms.remove(0),
            _ => Cond::And(terms),
        };
        let key = (alt.min, alt.max);
        match groups.iter_mut().find(|g| g.0 == key) {
            Some(g) => g.1.push(conj),
            None => groups.push((key, vec![conj])),
        }
    }
    // Each integer test comes with its negation; drop the forms the condition does not use.
    let mut all = p.all;
    let mut used = vec![false; all.len()];
    groups.iter().flat_map(|g| &g.1).for_each(|c| mark_used(c, &mut used));
    if all.iter().zip(&used).any(|(s, &u)| !u && matches!(s.kind, YaraStringKind::Test(_))) {
        let mut map = vec![usize::MAX; all.len()];
        let mut kept = Vec::with_capacity(all.len());
        for (k, s) in all.into_iter().enumerate() {
            if used[k] || !matches!(s.kind, YaraStringKind::Test(_)) {
                map[k] = kept.len();
                kept.push(s);
            }
        }
        all = kept;
        groups.iter_mut().flat_map(|g| &mut g.1).for_each(|c| renumber(c, &map));
    }
    let mut out = Vec::with_capacity(groups.len());
    for ((min, max), mut conds) in groups {
        let cond = if conds.len() == 1 { conds.remove(0) } else { Cond::Or(conds) };
        let mut expr = String::new();
        emit_cond(&cond, &mut expr)?;
        if expr.len() > MAX_EXPR_LEN {
            return Err(SkipReason::Unsupported);
        }
        out.push((expr, min, max));
    }
    if out.is_empty() {
        return Err(SkipReason::NeverMatches);
    }
    Ok((out, all, p.long))
}

/// Mark the strings `c` (from [`nnf`]) refers to.
fn mark_used(c: &Cond, used: &mut [bool]) {
    match c {
        Cond::Count(i, ..) => used[*i] = true,
        Cond::Distinct(set, _) => set.iter().for_each(|&i| used[i] = true),
        Cond::And(v) | Cond::Or(v) => v.iter().for_each(|x| mark_used(x, used)),
        _ => {}
    }
}

/// Renumber the strings `c` (from [`nnf`]) refers to by `map`.
fn renumber(c: &mut Cond, map: &[usize]) {
    match c {
        Cond::Count(i, ..) => *i = map[*i],
        Cond::Distinct(set, _) => set.iter_mut().for_each(|i| *i = map[*i]),
        Cond::And(v) | Cond::Or(v) => v.iter_mut().for_each(|x| renumber(x, map)),
        _ => {}
    }
}

/// Parse a quoted YARA string literal (`"..."`) from condition tokens.
fn parse_quoted_bytes(tok: &str) -> Result<Vec<u8>> {
    let inner = tok.strip_prefix('"').and_then(|s| s.strip_suffix('"')).ok_or_else(|| anyhow::anyhow!("expected quoted string"))?;
    let b = inner.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            match b[i + 1] {
                b'"' => { out.push(b'"'); i += 2; }
                b'\\' => { out.push(b'\\'); i += 2; }
                b'n' => { out.push(b'\n'); i += 2; }
                b'r' => { out.push(b'\r'); i += 2; }
                b't' => { out.push(b'\t'); i += 2; }
                b'x' if i + 3 < b.len() => {
                    let h = std::str::from_utf8(&b[i + 2..i + 4])?;
                    out.push(u8::from_str_radix(h, 16)?);
                    i += 4;
                }
                _ => bail!("unsupported escape in condition string"),
            }
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn parse_quoted_md5(tok: &str) -> Result<[u8; 16]> {
    let s = parse_quoted_bytes(tok)?;
    if s.len() != 32 {
        bail!("imphash must be 32 hex chars");
    }
    let hex_str = std::str::from_utf8(&s)?;
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex_str[i * 2..i * 2 + 2], 16)?;
    }
    Ok(out)
}

/// YARA modules that are not supported at all (`pe`, `elf`, and `dotnet` have partial support
/// handled directly by `CondParser`).
const MODULES: [&str; 10] = ["math", "hash", "cuckoo", "magic", "time", "console", "string", "lnk", "macho", "dex"];

/// The construct that keeps a condition from being translated, when it is one that will stay
/// out of reach: an unsupported module, a loop.
fn cond_blocker(toks: &[&str]) -> Option<SkipReason> {
    let module = toks.windows(2).find_map(|w| MODULES.iter().find(|&&m| m == w[0] && w[1] == ".").copied());
    if let Some(m) = module {
        return Some(SkipReason::Module(m));
    }
    toks.contains(&"for").then_some(SkipReason::ForLoop)
}
