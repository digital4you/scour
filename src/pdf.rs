//! Safe PDF stream extraction and filter decoding (/FlateDecode, /ASCIIHexDecode,
//! /ASCII85Decode, /LZWDecode, chained filter arrays, and /JS string literals).

use std::io::Read;

const MAX_PDF_STREAMS: usize = 512;

#[derive(Clone, Copy, Debug)]
enum Filter {
    Flate,
    AsciiHex,
    Ascii85,
    Lzw,
}

/// Extract and decode streams from a PDF document under strict size limits.
pub fn extract_streams(data: &[u8], max_stream_size: usize, max_total_size: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut total = 0usize;
    let mut pos = 0usize;

    while pos < data.len() && out.len() < MAX_PDF_STREAMS && total < max_total_size {
        let Some(rel) = memchr::memmem::find(&data[pos..], b"stream") else { break };
        let kw = pos + rel;
        // Must not be `endstream`
        if kw >= 3 && &data[kw - 3..kw] == b"end" {
            pos = kw + 6;
            continue;
        }
        // After `stream`, PDF requires `\r\n` or `\n` (some broken PDFs have spaces before newline)
        let mut sstart = kw + 6;
        while sstart < data.len() && (data[sstart] == b' ' || data[sstart] == b'\t') {
            sstart += 1;
        }
        if data.get(sstart..sstart + 2) == Some(b"\r\n") {
            sstart += 2;
        } else if data.get(sstart) == Some(&b'\n') || data.get(sstart) == Some(&b'\r') {
            sstart += 1;
        } else {
            pos = kw + 6;
            continue;
        }

        let Some(end_rel) = memchr::memmem::find(&data[sstart..], b"endstream") else { break };
        let mut send = sstart + end_rel;
        pos = send + 9;
        // Trim trailing EOL before endstream
        if send > sstart && data[send - 1] == b'\n' {
            send -= 1;
            if send > sstart && data[send - 1] == b'\r' {
                send -= 1;
            }
        } else if send > sstart && data[send - 1] == b'\r' {
            send -= 1;
        }
        if send <= sstart {
            continue;
        }
        let raw = &data[sstart..send];

        // Inspect enclosing object dictionary ONLY (stop at previous `endobj` / `endstream`
        // so we never inherit a `/Filter` from an earlier PDF object, e.g. uncompressed `/EmbeddedFile`!)
        let window_start = kw.saturating_sub(4096);
        let pre = &data[window_start..kw];
        let after_endobj = memchr::memmem::rfind(pre, b"endobj").map(|p| window_start + p + 6).unwrap_or(window_start);
        let after_endstream = memchr::memmem::rfind(pre, b"endstream").map(|p| window_start + p + 9).unwrap_or(window_start);
        let dict_start = after_endobj.max(after_endstream);
        let dict = &data[dict_start..kw];
        let filters = parse_filters(dict);
        let early_change = !memchr::memmem::find(dict, b"/EarlyChange 0").is_some();

        let budget = max_stream_size.min(max_total_size.saturating_sub(total));
        if budget == 0 {
            break;
        }

        let decoded = if filters.is_empty() {
            if raw.len() <= budget {
                Some(raw.to_vec())
            } else {
                None
            }
        } else {
            apply_filters(raw, &filters, early_change, budget)
        };

        if let Some(buf) = decoded {
            if !buf.is_empty() {
                total += buf.len();
                out.push(buf);
            }
        }
    }
    out
}

fn parse_filters(dict: &[u8]) -> Vec<Filter> {
    // Use the LAST `/Filter` before `stream` so we match this object's dictionary
    let mut last_pos = None;
    let mut p = 0;
    while let Some(rel) = memchr::memmem::find(&dict[p..], b"/Filter") {
        last_pos = Some(p + rel + 7);
        p += rel + 7;
    }
    let Some(start) = last_pos else { return Vec::new() };
    let rest = &dict[start..];
    let mut i = 0;
    while i < rest.len() && rest[i].is_ascii_whitespace() {
        i += 1;
    }
    let slice = if rest.get(i) == Some(&b'[') {
        let end = memchr::memchr(b']', &rest[i..]).map_or(rest.len(), |x| i + x);
        &rest[i + 1..end]
    } else {
        // Single filter name up to next whitespace / delimiter
        let end = rest[i..].iter().position(|&c| c.is_ascii_whitespace() || matches!(c, b'/' | b'>' | b']' | b'(') && rest[i] != c).unwrap_or(rest.len() - i);
        // Handle `/FlateDecode/Length` where the second `/` ends the first name
        let name_end = if rest.get(i) == Some(&b'/') {
            rest[i + 1..].iter().position(|&c| c.is_ascii_whitespace() || matches!(c, b'/' | b'>' | b']' | b'[' | b'(')).map_or(rest.len(), |x| i + 1 + x)
        } else {
            i + end
        };
        &rest[i..name_end]
    };

    let mut out = Vec::new();
    let mut j = 0;
    while j < slice.len() {
        if slice[j] == b'/' {
            let st = j + 1;
            let mut en = st;
            while en < slice.len() && !slice[en].is_ascii_whitespace() && !matches!(slice[en], b'/' | b']' | b'>' | b'[') {
                en += 1;
            }
            match &slice[st..en] {
                b"FlateDecode" | b"Fl" => out.push(Filter::Flate),
                b"ASCIIHexDecode" | b"AHx" => out.push(Filter::AsciiHex),
                b"ASCII85Decode" | b"A85" => out.push(Filter::Ascii85),
                b"LZWDecode" | b"LZW" => out.push(Filter::Lzw),
                _ => {}
            }
            j = en;
        } else {
            j += 1;
        }
    }
    out
}

fn apply_filters(raw: &[u8], filters: &[Filter], early_change: bool, max_out: usize) -> Option<Vec<u8>> {
    let mut cur: Vec<u8> = raw.to_vec();
    for &f in filters {
        let next = match f {
            Filter::Flate => decode_flate(&cur, max_out)?,
            Filter::AsciiHex => decode_ascii_hex(&cur, max_out),
            Filter::Ascii85 => decode_ascii85(&cur, max_out)?,
            Filter::Lzw => decode_lzw(&cur, early_change, max_out)?,
        };
        cur = next;
        if cur.is_empty() || cur.len() > max_out {
            return None;
        }
    }
    Some(cur)
}

fn decode_flate(input: &[u8], max_out: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let res = flate2::read::ZlibDecoder::new(input).take((max_out + 1) as u64).read_to_end(&mut out);
    if res.is_ok() && !out.is_empty() && out.len() <= max_out {
        return Some(out);
    }
    // Some PDFs have broken trailing checksums after valid output or raw deflate streams
    if !out.is_empty() && out.len() <= max_out {
        return Some(out);
    }
    out.clear();
    let _ = flate2::read::DeflateDecoder::new(input).take((max_out + 1) as u64).read_to_end(&mut out);
    if !out.is_empty() && out.len() <= max_out {
        Some(out)
    } else {
        None
    }
}

pub fn decode_ascii_hex(input: &[u8], max_out: usize) -> Vec<u8> {
    fn hv(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity((input.len() / 2).min(max_out).min(1 << 20));
    let mut hi: Option<u8> = None;
    for &b in input {
        if b == b'>' {
            break;
        }
        let Some(v) = hv(b) else { continue };
        match hi.take() {
            None => hi = Some(v),
            Some(h) => {
                if out.len() >= max_out {
                    break;
                }
                out.push((h << 4) | v);
            }
        }
    }
    if let Some(h) = hi {
        if out.len() < max_out {
            out.push(h << 4);
        }
    }
    out
}

pub fn decode_ascii85(input: &[u8], max_out: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len().min(max_out).min(1 << 20));
    let mut grp = [0u32; 5];
    let mut n = 0usize;
    let mut i = 0;
    while i < input.len() && out.len() < max_out {
        let b = input[i];
        i += 1;
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'~' {
            break;
        }
        if b == b'z' && n == 0 {
            if out.len() + 4 > max_out {
                return None;
            }
            out.extend_from_slice(&[0, 0, 0, 0]);
            continue;
        }
        if !(b'!'..=b'u').contains(&b) {
            return None;
        }
        grp[n] = (b - b'!') as u32;
        n += 1;
        if n == 5 {
            let mut v: u64 = 0;
            for &g in &grp {
                v = v * 85 + g as u64;
            }
            if v > u32::MAX as u64 {
                return None;
            }
            if out.len() + 4 > max_out {
                return None;
            }
            out.extend_from_slice(&(v as u32).to_be_bytes());
            n = 0;
        }
    }
    if n >= 2 {
        let mut v: u64 = 0;
        for j in 0..5 {
            let g = if j < n { grp[j] } else { 84 };
            v = v * 85 + g as u64;
        }
        if v <= u32::MAX as u64 {
            let bytes = (v as u32).to_be_bytes();
            let take = (n - 1).min(max_out - out.len());
            out.extend_from_slice(&bytes[..take]);
        }
    }
    Some(out)
}

/// PDF MSB-first variable-width (9..=12 bit) LZW decoder.
pub fn decode_lzw(input: &[u8], early_change: bool, max_out: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut dict: Vec<Vec<u8>> = (0..=255u8).map(|b| vec![b]).collect();
    dict.push(Vec::new()); // 256: clear
    dict.push(Vec::new()); // 257: EOD

    let mut bit_buf: u64 = 0;
    let mut bits_in: u32 = 0;
    let mut idx = 0usize;
    let mut code_size: u32 = 9;
    let mut prev: Option<Vec<u8>> = None;

    let next_code = |idx: &mut usize, bit_buf: &mut u64, bits_in: &mut u32, code_size: u32| -> Option<usize> {
        while *bits_in < code_size {
            if *idx >= input.len() {
                return None;
            }
            *bit_buf = (*bit_buf << 8) | input[*idx] as u64;
            *idx += 1;
            *bits_in += 8;
        }
        *bits_in -= code_size;
        let mask = (1u64 << code_size) - 1;
        Some(((*bit_buf >> *bits_in) & mask) as usize)
    };

    while let Some(code) = next_code(&mut idx, &mut bit_buf, &mut bits_in, code_size) {
        if code == 257 {
            break; // EOD
        }
        if code == 256 {
            dict.truncate(258);
            code_size = 9;
            prev = None;
            continue;
        }
        let entry = if code < dict.len() {
            dict[code].clone()
        } else if code == dict.len() {
            let p = prev.as_ref()?;
            let mut e = p.clone();
            e.push(*p.first()?);
            e
        } else {
            return None;
        };
        if out.len() + entry.len() > max_out {
            return None;
        }
        out.extend_from_slice(&entry);
        if let Some(p) = &prev {
            if dict.len() < 4096 {
                let mut new_ent = p.clone();
                new_ent.push(entry[0]);
                dict.push(new_ent);
                let thresh = if early_change { dict.len() + 1 } else { dict.len() };
                if thresh == (1 << code_size) && code_size < 12 {
                    code_size += 1;
                }
            }
        }
        prev = Some(entry);
    }
    Some(out)
}
