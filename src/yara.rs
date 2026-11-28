//! YARA `.yar` / `.yara` rule parser that compiles common YARA rules directly into
//! scour's trigger-indexed logical signature engine.
//!
//! Supported YARA subset:
//! - Strings: `"escaped text"` (`ascii`, `wide`, `nocase`, `fullword`),
//!   `{ hex ?? [min-max] (AA|BB) }`, `/regex/ism`
//! - Conditions: `$id`, `#id > N` / `== N` / `< N`, `and`, `or`, `not`, parentheses,
//!   `any of them`, `all of them`, `N of them`, `any/all/N of ($prefix*)`,
//!   `filesize < N` / `> N` (with KB/MB suffixes), `uint16(0) == 0x5A4D` -> Target:1 / Target:0.

use anyhow::{bail, Result};

#[derive(Debug, Clone)]
pub enum YaraStringKind {
    Hex(String), // ClamAV hex pattern string
    Regex { pat: String, flags: u8 },
}

#[derive(Debug, Clone)]
pub struct YaraString {
    pub id: String, // e.g. "$a"
    pub kind: YaraStringKind,
    pub nocase: bool,
    pub wide: bool,
    pub ascii: bool,
    pub fullword: bool,
}

#[derive(Debug)]
pub struct YaraRule {
    pub name: String,
    pub target: u8,
    pub min_fsize: u32,
    pub max_fsize: u32,
    pub strings: Vec<YaraString>,
    /// ClamAV-compatible logical expression over `0..strings.len()`
    pub clam_expr: String,
}

fn strip_comments(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let mut in_str = false;
    let mut in_re = false;
    while i < b.len() {
        if in_str {
            if b[i] == b'\\' && i + 1 < b.len() {
                out.push(b[i] as char);
                out.push(b[i + 1] as char);
                i += 2;
                continue;
            }
            if b[i] == b'"' {
                in_str = false;
            }
            out.push(b[i] as char);
            i += 1;
            continue;
        }
        if in_re {
            if b[i] == b'\\' && i + 1 < b.len() {
                out.push(b[i] as char);
                out.push(b[i + 1] as char);
                i += 2;
                continue;
            }
            if b[i] == b'/' {
                in_re = false;
            }
            out.push(b[i] as char);
            i += 1;
            continue;
        }
        if b[i] == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' { i += 1; }
            continue;
        }
        if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') { i += 1; }
            i = (i + 2).min(b.len());
            out.push(' ');
            continue;
        }
        if b[i] == b'"' {
            in_str = true;
        } else if b[i] == b'/' && out.trim_end().ends_with('=') {
            in_re = true;
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

/// Parse all supported rules from a `.yar`/`.yara` file. Returns `(parsed_rules, skipped_count)`.
pub fn parse_yara_file(src: &str) -> (Vec<YaraRule>, u64) {
    let clean = strip_comments(src);
    let mut rules = Vec::new();
    let mut skipped = 0u64;
    let bytes = clean.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        // Find `rule <ident>` at word boundary
        let Some(rel) = clean[i..].find("rule") else { break };
        let kw = i + rel;
        let pre_ok = kw == 0 || !bytes[kw - 1].is_ascii_alphanumeric() && bytes[kw - 1] != b'_';
        let post_ok = bytes.get(kw + 4).is_some_and(|c| c.is_ascii_whitespace());
        if !pre_ok || !post_ok {
            i = kw + 4;
            continue;
        }
        let mut p = kw + 4;
        while p < bytes.len() && bytes[p].is_ascii_whitespace() { p += 1; }
        let name_st = p;
        while p < bytes.len() && (bytes[p].is_ascii_alphanumeric() || bytes[p] == b'_') { p += 1; }
        let name = clean[name_st..p].to_string();
        // Skip optional `: tag1 tag2` until `{`
        let Some(brace_rel) = clean[p..].find('{') else { break };
        let body_start = p + brace_rel + 1;
        // Find matching closing `}` (tracking quotes & nested `{}` for hex strings)
        let mut depth = 1usize;
        let mut q = body_start;
        let mut in_s = false;
        while q < bytes.len() && depth > 0 {
            if in_s {
                if bytes[q] == b'\\' { q += 2; continue; }
                if bytes[q] == b'"' { in_s = false; }
            } else {
                match bytes[q] {
                    b'"' => in_s = true,
                    b'{' => depth += 1,
                    b'}' => depth -= 1,
                    _ => {}
                }
            }
            q += 1;
        }
        if depth != 0 {
            break;
        }
        let body = &clean[body_start..q - 1];
        i = q;
        if name.is_empty() {
            continue;
        }
        match parse_rule_body(&name, body) {
            Ok(r) => rules.push(r),
            Err(_) => skipped += 1,
        }
    }
    (rules, skipped)
}

fn find_section(body: &str, name: &str) -> Option<usize> {
    let b = body.as_bytes();
    let needle = format!("{name}:");
    let mut pos = 0;
    while let Some(rel) = body[pos..].find(&needle) {
        let idx = pos + rel;
        let pre_ok = idx == 0 || b[idx - 1].is_ascii_whitespace();
        if pre_ok {
            return Some(idx + needle.len());
        }
        pos = idx + needle.len();
    }
    None
}

fn parse_rule_body(name: &str, body: &str) -> Result<YaraRule> {
    let cond_st = find_section(body, "condition").ok_or_else(|| anyhow::anyhow!("no condition"))?;
    let cond_raw = body[cond_st..].trim();
    let strings_raw = if let Some(str_st) = find_section(body, "strings") {
        let end = cond_st - "condition:".len();
        if str_st < end { &body[str_st..end] } else { "" }
    } else {
        ""
    };

    let strings = parse_strings_section(strings_raw)?;
    if strings.is_empty() || strings.len() > 64 {
        bail!("unsupported string count");
    }

    let (clam_expr, target, min_fsize, max_fsize) = translate_condition(cond_raw, &strings)?;
    Ok(YaraRule {
        name: format!("Yara.{name}"),
        target,
        min_fsize,
        max_fsize,
        strings,
        clam_expr,
    })
}

fn parse_strings_section(s: &str) -> Result<Vec<YaraString>> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() { i += 1; }
        if i >= bytes.len() { break; }
        if bytes[i] != b'$' {
            bail!("expected $ in strings section");
        }
        let id_st = i;
        i += 1;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') { i += 1; }
        let id = s[id_st..i].to_string();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() { i += 1; }
        if bytes.get(i) != Some(&b'=') { bail!("expected ="); }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() { i += 1; }

        let kind = match bytes.get(i).copied() {
            Some(b'"') => {
                i += 1;
                let mut raw = Vec::new();
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 1;
                        match bytes[i] {
                            b'n' => raw.push(b'\n'),
                            b'r' => raw.push(b'\r'),
                            b't' => raw.push(b'\t'),
                            b'\\' => raw.push(b'\\'),
                            b'"' => raw.push(b'"'),
                            b'x' if i + 2 < bytes.len() => {
                                let hex_nib = |c: u8| -> Result<u8> {
                                    match c {
                                        b'0'..=b'9' => Ok(c - b'0'),
                                        b'a'..=b'f' => Ok(c - b'a' + 10),
                                        b'A'..=b'F' => Ok(c - b'A' + 10),
                                        _ => bail!("invalid \\x hex escape"),
                                    }
                                };
                                let v = (hex_nib(bytes[i + 1])? << 4) | hex_nib(bytes[i + 2])?;
                                raw.push(v);
                                i += 2;
                            }
                            c => raw.push(c),
                        }
                        i += 1;
                    } else {
                        raw.push(bytes[i]);
                        i += 1;
                    }
                }
                if bytes.get(i) != Some(&b'"') { bail!("unclosed string"); }
                i += 1;
                let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
                YaraStringKind::Hex(hex)
            }
            Some(b'{') => {
                i += 1;
                let st = i;
                while i < bytes.len() && bytes[i] != b'}' { i += 1; }
                if bytes.get(i) != Some(&b'}') { bail!("unclosed hex"); }
                let hex_body = &s[st..i];
                i += 1;
                let clam_hex = yara_hex_to_clam(hex_body)?;
                YaraStringKind::Hex(clam_hex)
            }
            Some(b'/') => {
                i += 1;
                let st = i;
                while i < bytes.len() {
                    if bytes[i] == b'\\' { i += 2; continue; }
                    if bytes[i] == b'/' { break; }
                    i += 1;
                }
                if bytes.get(i) != Some(&b'/') { bail!("unclosed regex"); }
                let pat = s[st..i].to_string();
                i += 1;
                let mut flags = 0u8;
                while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                    match bytes[i] {
                        b'i' => flags |= crate::db::PCRE_I,
                        b's' => flags |= crate::db::PCRE_S,
                        b'm' => flags |= crate::db::PCRE_M,
                        _ => {}
                    }
                    i += 1;
                }
                YaraStringKind::Regex { pat, flags }
            }
            _ => bail!("unsupported string value"),
        };

        // Modifiers until next `$` or EOF
        let mut nocase = false;
        let mut wide = false;
        let mut ascii = false;
        let mut fullword = false;
        loop {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() { i += 1; }
            if i >= bytes.len() || bytes[i] == b'$' { break; }
            let mst = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') { i += 1; }
            match &s[mst..i] {
                "nocase" => nocase = true,
                "wide" => wide = true,
                "ascii" => ascii = true,
                "fullword" => fullword = true,
                "private" => {}
                _ => bail!("unsupported yara modifier {}", &s[mst..i]),
            }
        }
        out.push(YaraString { id, kind, nocase, wide, ascii, fullword });
    }
    Ok(out)
}

fn yara_hex_to_clam(s: &str) -> Result<String> {
    let mut out = String::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c == b'[' {
            let end = s[i..].find(']').ok_or_else(|| anyhow::anyhow!("unclosed jump"))? + i;
            let inner: String = s[i + 1..end].chars().filter(|c| !c.is_whitespace()).collect();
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

fn translate_condition(cond: &str, strings: &[YaraString]) -> Result<(String, u8, u32, u32)> {
    // Strip top-level `filesize` / `uint16(0) == 0x5A4D` clauses AND'd into the condition
    let mut target = 0u8;
    let mut min_fsize = 0u32;
    let mut max_fsize = u32::MAX;

    // Normalize simple patterns by tokenizing
    let tokens = tokenize_cond(cond)?;
    let mut i = 0;
    let mut parts: Vec<String> = Vec::new();
    let mut cur_ops: Vec<String> = Vec::new();

    // Helper to resolve `$id` -> index
    let find_id = |id: &str| -> Result<usize> {
        strings.iter().position(|s| s.id == id).ok_or_else(|| anyhow::anyhow!("unknown {id}"))
    };
    let matching_indices = |pat: &str| -> Vec<usize> {
        if pat == "them" {
            (0..strings.len()).collect()
        } else if let Some(prefix) = pat.strip_suffix('*') {
            strings.iter().enumerate().filter(|(_, s)| s.id.starts_with(prefix)).map(|(i, _)| i).collect()
        } else {
            strings.iter().enumerate().filter(|(_, s)| s.id == pat).map(|(i, _)| i).collect()
        }
    };

    while i < tokens.len() {
        let t = tokens[i].as_str();
        // Handle `filesize < N` / `filesize > N`
        if t == "filesize" && i + 2 < tokens.len() {
            let op = tokens[i + 1].as_str();
            let val = parse_yara_size(&tokens[i + 2])?;
            match op {
                "<" => max_fsize = max_fsize.min(val.saturating_sub(1)),
                "<=" => max_fsize = max_fsize.min(val),
                ">" => min_fsize = min_fsize.max(val.saturating_add(1)),
                ">=" => min_fsize = min_fsize.max(val),
                _ => bail!("unsupported filesize op"),
            }
            // Drop preceding `and` or following `and`
            if cur_ops.last().map(|s| s.as_str()) == Some("&") {
                cur_ops.pop();
            } else if tokens.get(i + 3).map(|s| s.as_str()) == Some("and") {
                i += 1;
            }
            i += 3;
            continue;
        }
        // Handle `uint16(0) == 0x5A4D` (PE check)
        if t == "uint16" && tokens.get(i + 1).map(|s| s.as_str()) == Some("(")
            && tokens.get(i + 2).map(|s| s.as_str()) == Some("0")
            && tokens.get(i + 3).map(|s| s.as_str()) == Some(")")
            && tokens.get(i + 4).map(|s| s.as_str()) == Some("==")
            && tokens.get(i + 5).is_some_and(|v| v.eq_ignore_ascii_case("0x5a4d"))
        {
            target = 1;
            if cur_ops.last().map(|s| s.as_str()) == Some("&") {
                cur_ops.pop();
            } else if tokens.get(i + 6).map(|s| s.as_str()) == Some("and") {
                i += 1;
            }
            i += 6;
            continue;
        }
        match t {
            "and" => cur_ops.push("&".into()),
            "or" => cur_ops.push("|".into()),
            "(" => cur_ops.push("(".into()),
            ")" => cur_ops.push(")".into()),
            "not" => {
                if let Some(next) = tokens.get(i + 1) {
                    if next.starts_with('$') {
                        let idx = find_id(next)?;
                        cur_ops.push(format!("({idx}=0)"));
                        i += 2;
                        continue;
                    }
                }
                bail!("unsupported not expr");
            }
            "any" | "all" => {
                if tokens.get(i + 1).map(|s| s.as_str()) != Some("of") {
                    bail!("expected 'of'");
                }
                let (idxs, consumed) = parse_of_target(&tokens[i + 2..], &matching_indices)?;
                if idxs.is_empty() { bail!("empty of set"); }
                let sep = if t == "all" { "&" } else { "|" };
                let expr = idxs.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(sep);
                cur_ops.push(format!("({expr})"));
                i += 2 + consumed;
                continue;
            }
            _ if t.chars().all(|c| c.is_ascii_digit()) && tokens.get(i + 1).map(|s| s.as_str()) == Some("of") => {
                let n: u32 = t.parse()?;
                let (idxs, consumed) = parse_of_target(&tokens[i + 2..], &matching_indices)?;
                if idxs.is_empty() || n == 0 { bail!("invalid N of"); }
                let expr = idxs.iter().map(|x| x.to_string()).collect::<Vec<_>>().join("|");
                if n == 1 {
                    cur_ops.push(format!("({expr})"));
                } else {
                    cur_ops.push(format!("(({expr})>{},{})", n - 1, n - 1));
                }
                i += 2 + consumed;
                continue;
            }
            _ if t.starts_with('$') => {
                let idx = find_id(t)?;
                cur_ops.push(idx.to_string());
            }
            _ if t.starts_with('#') && i + 2 < tokens.len() => {
                let id = format!("${}", &t[1..]);
                let idx = find_id(&id)?;
                let op = tokens[i + 1].as_str();
                let n: u32 = tokens[i + 2].parse()?;
                let expr = match op {
                    "==" => format!("({idx}={n})"),
                    ">" => format!("({idx}>{n})"),
                    ">=" => format!("({idx}>{})", n.saturating_sub(1)),
                    "<" => format!("({idx}<{n})"),
                    "<=" => format!("({idx}<{})", n.saturating_add(1)),
                    _ => bail!("unsupported count op {op}"),
                };
                cur_ops.push(expr);
                i += 3;
                continue;
            }
            other => bail!("unsupported yara condition token {other:?}"),
        }
        i += 1;
    }
    parts.extend(cur_ops);
    let expr = parts.join("");
    if expr.is_empty() {
        bail!("empty yara condition");
    }
    Ok((expr, target, min_fsize, max_fsize))
}

fn parse_of_target(toks: &[String], matcher: &dyn Fn(&str) -> Vec<usize>) -> Result<(Vec<usize>, usize)> {
    let Some(first) = toks.first() else { bail!("missing of target") };
    if first == "them" {
        return Ok((matcher("them"), 1));
    }
    if first == "(" {
        let mut idxs = Vec::new();
        let mut k = 1;
        while k < toks.len() && toks[k] != ")" {
            if toks[k] != "," {
                for id in matcher(&toks[k]) {
                    if !idxs.contains(&id) {
                        idxs.push(id);
                    }
                }
            }
            k += 1;
        }
        if toks.get(k).map(|s| s.as_str()) != Some(")") {
            bail!("unclosed of(...)");
        }
        return Ok((idxs, k + 1));
    }
    Ok((matcher(first), 1))
}

fn tokenize_cond(s: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if matches!(b[i], b'(' | b')' | b',') {
            out.push((b[i] as char).to_string());
            i += 1;
            continue;
        }
        if matches!(b[i], b'=' | b'!' | b'<' | b'>') {
            if b.get(i + 1) == Some(&b'=') {
                out.push(s[i..i + 2].to_string());
                i += 2;
            } else {
                out.push(s[i..i + 1].to_string());
                i += 1;
            }
            continue;
        }
        let st = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && !matches!(b[i], b'(' | b')' | b',' | b'=' | b'!' | b'<' | b'>') {
            i += 1;
        }
        out.push(s[st..i].to_string());
    }
    Ok(out)
}
