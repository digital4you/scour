//! Excel 4.0 (XLM) macro sheets and DDE. OOXML (ECMA-376): `xl/workbook.xml` sheet states and
//! defined names, `xl/_rels/workbook.xml.rels` macro-sheet relationships, `xl/macrosheets/*`
//! formulas; Word field codes in `w:instrText` / `w:fldSimple`. BIFF8 (MS-XLS 2.4.28 BoundSheet8,
//! 2.4.150 Lbl, 2.4.127 Formula with Ftab function numbers EXEC 0x6E, REGISTER 0x95, CALL 0x96 in
//! PtgFuncVar tokens) in the `Workbook` stream and DDE field codes in the `WordDocument` text
//! (MS-DOC field begin character 0x13). Not reached: XLSB macro-sheet formulas, BIFF8 command
//! equivalents such as FORMULA.FILL, formulas built in other cells at run time.

use super::{first_word, lower, Collector, Sig, COMMANDS};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use std::sync::OnceLock;

const MAX_XML: usize = 8 << 20;
const MAX_SHEETS: usize = 256;
const MAX_RECORDS: usize = 1 << 20;
const MAX_FIELD_TEXT: usize = 64 << 10;
/// Longest start tag read.
const MAX_TAG: usize = 4096;

/// OOXML workbook facts, collected in the frame of the package.
#[derive(Default)]
pub(super) struct Workbook {
    macro_sheet: Option<String>,
    exec: Option<String>,
    /// `(r:id, state, name)` of each `<sheet>` with a state.
    sheets: Vec<(String, String, String)>,
    macro_ids: Vec<String>,
    rels_seen: bool,
    auto_open: Option<String>,
}

/// Value of attribute `key` in one XML start tag.
fn attr(tag: &[u8], key: &str) -> Option<String> {
    let pat = format!(" {key}=\"");
    let i = memchr::memmem::find(tag, pat.as_bytes())? + pat.len();
    let end = memchr::memchr(b'"', &tag[i..])?;
    Some(String::from_utf8_lossy(&tag[i..i + end]).into_owned())
}

/// Start tags `<NAME ...>` in `xml`.
fn tags<'a>(xml: &'a [u8], name: &str) -> Vec<&'a [u8]> {
    let open = format!("<{name} ");
    memchr::memmem::find_iter(xml, open.as_bytes())
        .take(MAX_SHEETS * 4)
        .map(|i| {
            let w = &xml[i..xml.len().min(i + MAX_TAG)];
            let end = i + memchr::memchr(b'>', w).unwrap_or(w.len());
            &xml[i..end]
        })
        .collect()
}

const XLM_FUNCS: &[(&str, &str)] = &[("exec(", "EXEC"), ("call(", "CALL"), ("register(", "REGISTER"), ("formula.fill(", "FORMULA.FILL")];

/// An OOXML part read by name; true when the part is handled here (not a script).
pub(super) fn ooxml_part(c: &mut Collector, data: &[u8], name: &str, d: usize) -> bool {
    let low = name.to_ascii_lowercase();
    let data = &data[..data.len().min(MAX_XML)];
    if low.starts_with("xl/macrosheets/") {
        let exec = low.ends_with(".xml").then(|| first_word(&lower(data, MAX_XML), XLM_FUNCS, false)).flatten();
        if let Some(wb) = d.checked_sub(1).and_then(|p| c.acc(p)).map(|a| &mut a.xl) {
            wb.macro_sheet.get_or_insert_with(|| super::clip(name, 80));
            if let Some(e) = exec {
                wb.exec.get_or_insert_with(|| format!("{e} in {}", super::clip(name, 60)));
            }
        }
        return true;
    }
    if low == "xl/workbook.xml" {
        let mut sheets = Vec::new();
        for t in tags(data, "sheet").into_iter().take(MAX_SHEETS) {
            if let Some(state) = attr(t, "state") {
                sheets.push((attr(t, "r:id").unwrap_or_default(), state, attr(t, "name").unwrap_or_default()));
            }
        }
        let auto = tags(data, "definedName").into_iter().filter_map(|t| attr(t, "name")).find(|n| {
            let n = n.to_ascii_lowercase();
            n.starts_with("_xlnm.auto_open") || n.starts_with("auto_open")
        });
        if let Some(wb) = d.checked_sub(1).and_then(|p| c.acc(p)).map(|a| &mut a.xl) {
            wb.sheets = sheets;
            wb.auto_open = auto;
        }
        return true;
    }
    if low == "xl/_rels/workbook.xml.rels" {
        let ids: Vec<String> = tags(data, "Relationship")
            .into_iter()
            .filter(|t| attr(t, "Type").is_some_and(|ty| ty.to_ascii_lowercase().contains("macrosheet")))
            .filter_map(|t| attr(t, "Id"))
            .collect();
        if let Some(wb) = d.checked_sub(1).and_then(|p| c.acc(p)).map(|a| &mut a.xl) {
            wb.macro_ids = ids;
            wb.rels_seen = true;
        }
        return true;
    }
    if low.starts_with("word/") && low.ends_with(".xml") {
        if memchr::memmem::find(data, b"instr").is_some() {
            word_fields(c, &field_codes(data), d);
        }
        return true;
    }
    false
}

/// Signals of a complete OOXML workbook (frame of the package at `idx`).
pub(super) fn finish_workbook(c: &mut Collector, wb: &Workbook, idx: usize) {
    let Some(sheet) = &wb.macro_sheet else { return };
    c.add_at(Sig::XlmMacroSheet, sheet, idx);
    for (id, state, name) in &wb.sheets {
        // with the relationships, only macro sheets count; without them, any very hidden sheet
        let is_macro = if wb.rels_seen { wb.macro_ids.contains(id) } else { state == "veryHidden" };
        if !is_macro {
            continue;
        }
        match state.as_str() {
            "veryHidden" => c.add_at(Sig::XlmVeryHidden, &super::clip(name, 60), idx),
            "hidden" => c.add_at(Sig::XlmHidden, &super::clip(name, 60), idx),
            _ => {}
        }
    }
    if let Some(n) = &wb.auto_open {
        c.add_at(Sig::XlmAutoOpen, &super::clip(n, 60), idx);
    }
    if let Some(e) = &wb.exec {
        c.add_at(Sig::XlmExec, e, idx);
    }
}

/// Field code text of a WordprocessingML part: `w:instrText` contents and `w:fldSimple`
/// `w:instr` values, in order (a code split over several runs is joined).
fn field_codes(xml: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < xml.len() && out.len() < MAX_FIELD_TEXT {
        let Some(rel) = memchr::memmem::find(&xml[i..], b"instr") else { break };
        let at = i + rel;
        let rest = &xml[at..xml.len().min(at + 4096)];
        if rest.starts_with(b"instrText") {
            // <w:instrText ...>TEXT</w:instrText>
            if let Some(gt) = memchr::memchr(b'>', rest) {
                if rest[..gt].ends_with(b"/") {
                    i = at + gt;
                    continue;
                }
                let body = &rest[gt + 1..];
                let end = memchr::memchr(b'<', body).unwrap_or(body.len());
                out.extend_from_slice(&body[..end]);
                i = at + gt + 1 + end;
                continue;
            }
        } else if rest.starts_with(b"instr=\"") {
            let body = &rest[7..];
            let end = memchr::memchr(b'"', body).unwrap_or(body.len());
            out.extend_from_slice(&body[..end]);
            out.push(b' ');
            i = at + 7 + end;
            continue;
        }
        i = at + 5;
    }
    out
}

/// DDE signals of field code text (any case; Word field codes are case-insensitive).
fn word_fields(c: &mut Collector, codes: &[u8], d: usize) {
    if codes.is_empty() {
        return;
    }
    let low = codes.to_ascii_lowercase();
    let at = super::find_word(&low, "ddeauto", false).map(|i| (i, Sig::DdeAuto)).or_else(|| super::find_word(&low, "dde", false).map(|i| (i, Sig::DdeField)));
    let Some((i, sig)) = at else { return };
    let field = String::from_utf8_lossy(&codes[i..codes.len().min(i + 100)]).replace("&quot;", "\"");
    c.add_at(sig, &field, d);
    if let Some(w) = first_word(&low[i..], COMMANDS, false) {
        c.add_at(Sig::DdeCommand, &format!("{w} in DDE field"), d);
    }
}

fn word_markers() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(["\x13 DDE", "\x13DDE", "\x13\0 \0D\0D\0E\0", "\x13\0D\0D\0E\0"])
            .expect("static patterns")
    })
}

/// DDE field codes in the `WordDocument` stream of a binary Word file (8-bit or UTF-16LE text).
pub(super) fn word_binary(c: &mut Collector, data: &[u8], d: usize) {
    let Some(m) = word_markers().find_iter(data).next() else { return };
    let w = &data[m.start() + 1..data.len().min(m.start() + 1 + 400)];
    let text: Vec<u8> = w.iter().copied().filter(|&b| b != 0).take_while(|&b| b != 0x14 && b != 0x15).collect();
    word_fields(c, &text, d);
}

fn rd16(b: &[u8], o: usize) -> u16 {
    b.get(o..o + 2).map_or(0, |s| u16::from_le_bytes([s[0], s[1]]))
}

/// BIFF8 `Workbook` stream: macro sheets (BoundSheet8 dt = 1) with their visibility, the
/// Auto_Open name (built-in name 0x01 or a name starting with Auto_Open) and EXEC/CALL/REGISTER
/// in the macro sheets' formulas.
pub(super) fn biff(c: &mut Collector, data: &[u8], d: usize) {
    let mut pos = 0usize;
    let mut macro_sheets: Vec<(u32, u8, String)> = Vec::new();
    let mut auto_open = None;
    let mut n = 0;
    while pos + 4 <= data.len() && n < MAX_RECORDS {
        n += 1;
        let (typ, len) = (rd16(data, pos), rd16(data, pos + 2) as usize);
        let body = &data[pos + 4..data.len().min(pos + 4 + len)];
        match typ {
            0x0085 if body.len() >= 8 && body[5] == 1 && macro_sheets.len() < MAX_SHEETS => {
                let lb = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                let cch = body[6] as usize;
                let name = if body[7] & 1 == 0 {
                    String::from_utf8_lossy(&body[8..body.len().min(8 + cch)]).into_owned()
                } else {
                    let u: Vec<u16> = body[8..body.len().min(8 + 2 * cch)].chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]])).collect();
                    String::from_utf16_lossy(&u)
                };
                macro_sheets.push((lb, body[4] & 3, name));
            }
            0x0018 if body.len() >= 16 && auto_open.is_none() => {
                let builtin = rd16(body, 0) & 0x0020 != 0;
                let cch = body[3] as usize;
                let high = body[14] & 1 != 0;
                let first = body[15];
                if builtin && first == 0x01 {
                    auto_open = Some("Auto_Open (built-in name)".to_string());
                } else if !builtin && !high {
                    let name = &body[15..body.len().min(15 + cch)];
                    if name.len() >= 9 && name[..9].eq_ignore_ascii_case(b"auto_open") {
                        auto_open = Some(String::from_utf8_lossy(name).into_owned());
                    }
                }
            }
            0x000A => break,
            _ => {}
        }
        pos += 4 + len;
    }
    let Some(first) = macro_sheets.first() else { return };
    c.add_at(Sig::XlmMacroSheet, &super::clip(&first.2, 60), d);
    for (_, state, name) in &macro_sheets {
        match state {
            2 => c.add_at(Sig::XlmVeryHidden, &super::clip(name, 60), d),
            1 => c.add_at(Sig::XlmHidden, &super::clip(name, 60), d),
            _ => {}
        }
    }
    if let Some(a) = &auto_open {
        c.add_at(Sig::XlmAutoOpen, a, d);
    }
    // one record budget for all macro sheets; each substream walked once
    let mut budget = MAX_RECORDS;
    let mut walked: Vec<u32> = Vec::new();
    for (lb, _, name) in &macro_sheets {
        if walked.contains(lb) {
            continue;
        }
        walked.push(*lb);
        if let Some(f) = biff_exec(data, *lb as usize, &mut budget) {
            c.add_at(Sig::XlmExec, &format!("{f} in {}", super::clip(name, 60)), d);
            break;
        }
    }
}

/// EXEC, REGISTER or CALL as a PtgFuncVar token in a Formula record of the sheet substream at `start`.
fn biff_exec(data: &[u8], start: usize, budget: &mut usize) -> Option<&'static str> {
    let mut pos = start;
    let mut n = 0;
    while pos + 4 <= data.len() && *budget > 0 {
        *budget -= 1;
        n += 1;
        let (typ, len) = (rd16(data, pos), rd16(data, pos + 2) as usize);
        let body = &data[pos + 4..data.len().min(pos + 4 + len)];
        if typ == 0x000A && n > 1 {
            break;
        }
        if typ == 0x0006 && body.len() > 22 {
            let cce = rd16(body, 20) as usize;
            let rgce = &body[22..body.len().min(22 + cce)];
            for i in 0..rgce.len().saturating_sub(3) {
                if matches!(rgce[i], 0x22 | 0x42 | 0x62) {
                    let tab = u16::from_le_bytes([rgce[i + 2], rgce[i + 3]]);
                    match tab {
                        0x006E => return Some("EXEC"),
                        0x0095 => return Some("REGISTER"),
                        0x0096 => return Some("CALL"),
                        _ => {}
                    }
                }
            }
        }
        pos += 4 + len;
    }
    None
}
