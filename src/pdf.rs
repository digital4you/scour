//! Safe PDF stream extraction, empty-password RC4/AES-128 decryption, `/ObjStm`
//! object-stream unpacking, filter decoding (/FlateDecode, /ASCIIHexDecode,
//! /ASCII85Decode, /LZWDecode, chained filter arrays), and `/JS` extraction.

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use md5::{Digest, Md5};
use sha2::{Sha256, Sha384, Sha512};
use std::io::Read;

const MAX_PDF_STREAMS: usize = 512;

pub struct PdfAnalysis {
    pub streams: Vec<Vec<u8>>,
    pub has_js: bool,
    pub is_encrypted: bool,
    /// Open, additional and launch actions and embedded files, for the file heuristics
    /// (`heur::pdf`); only filled by [`analyze_pdf_with`] with `actions` set.
    pub actions: Option<crate::heur::pdf::PdfActions>,
}

#[derive(Clone, Copy, Debug)]
enum Filter {
    Flate,
    AsciiHex,
    Ascii85,
    Lzw,
}

/// Extract and decode streams from a PDF document under strict size limits.
#[cfg(test)]
pub fn extract_streams(data: &[u8], max_stream_size: usize, max_total_size: usize) -> Vec<Vec<u8>> {
    analyze_pdf(data, max_stream_size, max_total_size).streams
}

/// Full PDF deep inspection: empty-password decryption (R=2/3 RC4, R=4 AES-128),
/// stream decoding, `/ObjStm` object-stream unpacking, and `/JS`/`/Launch` extraction.
pub fn analyze_pdf(data: &[u8], max_stream_size: usize, max_total_size: usize) -> PdfAnalysis {
    analyze_pdf_with(data, max_stream_size, max_total_size, false)
}

/// [`analyze_pdf`], also collecting the actions the file heuristics look at when `actions` is
/// set: in the file itself and in the object streams it decodes anyway.
pub fn analyze_pdf_with(data: &[u8], max_stream_size: usize, max_total_size: usize, actions: bool) -> PdfAnalysis {
    let mut acts = actions.then(|| crate::heur::pdf::PdfActions::scan(data));
    let mut out = Vec::new();
    let mut total = 0usize;
    let is_encrypted = memchr::memmem::find(data, b"/Encrypt").is_some();
    let crypt = if is_encrypted { parse_pdf_encrypt_empty_pw(data) } else { None };
    let mut has_js = detect_pdf_active(data);

    // Extract inline `/JS (...)` and `/JS <hex>` literals from top-level PDF
    extract_js_strings(data, max_stream_size, max_total_size, &mut total, &mut out);

    let mut pos = 0usize;
    while pos < data.len() && out.len() < MAX_PDF_STREAMS && total < max_total_size {
        let Some(rel) = memchr::memmem::find(&data[pos..], b"stream") else { break };
        let kw = pos + rel;
        if kw >= 3 && &data[kw - 3..kw] == b"end" {
            pos = kw + 6;
            continue;
        }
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
        let raw_slice = &data[sstart..send];

        // Inspect enclosing object dictionary ONLY (stop at previous `endobj` / `endstream`)
        let window_start = kw.saturating_sub(4096);
        let pre = &data[window_start..kw];
        let after_endobj = memchr::memmem::rfind(pre, b"endobj").map(|p| window_start + p + 6).unwrap_or(window_start);
        let after_endstream = memchr::memmem::rfind(pre, b"endstream").map(|p| window_start + p + 9).unwrap_or(window_start);
        let dict_start = after_endobj.max(after_endstream);
        let dict = &data[dict_start..kw];
        let filters = parse_filters(dict);
        let early_change = memchr::memmem::find(dict, b"/EarlyChange 0").is_none();
        let is_objstm = memchr::memmem::find(dict, b"/ObjStm").is_some();

        // If PDF is encrypted with the empty password, decrypt the stream before applying filters
        let decrypted_owned;
        let raw: &[u8] = if let Some(ref c) = crypt {
            if let Some((obj_num, gen_num)) = parse_obj_header(dict) {
                if let Some(dec) = c.decrypt_stream(raw_slice, obj_num, gen_num) {
                    decrypted_owned = dec;
                    &decrypted_owned
                } else {
                    raw_slice
                }
            } else {
                raw_slice
            }
        } else {
            raw_slice
        };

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
                if is_objstm {
                    if detect_pdf_active(&buf) {
                        has_js = true;
                    }
                    if let Some(a) = acts.as_mut() {
                        a.add(&buf);
                    }
                    extract_js_strings(&buf, max_stream_size, max_total_size, &mut total, &mut out);
                }
                total += buf.len();
                out.push(buf);
            }
        }
    }
    if let Some(a) = acts.as_mut() {
        a.js |= has_js;
    }
    PdfAnalysis { streams: out, has_js, is_encrypted, actions: acts }
}

fn detect_pdf_active(b: &[u8]) -> bool {
    memchr::memmem::find(b, b"/JavaScript").is_some()
        || memchr::memmem::find(b, b"/JS ").is_some()
        || memchr::memmem::find(b, b"/JS(").is_some()
        || memchr::memmem::find(b, b"/JS<").is_some()
        || memchr::memmem::find(b, b"/JS\n").is_some()
        || memchr::memmem::find(b, b"/JS\r").is_some()
        || memchr::memmem::find(b, b"/Launch").is_some()
}

/// Extract inline `/JS (...)` literal strings and `/JS <hex>` strings for recursive scanning.
fn extract_js_strings(data: &[u8], max_one: usize, max_total: usize, total: &mut usize, out: &mut Vec<Vec<u8>>) {
    let mut pos = 0usize;
    let mut found = 0usize;
    while pos < data.len() && found < 32 && *total < max_total {
        let Some(rel) = memchr::memmem::find(&data[pos..], b"/JS") else { break };
        let mut i = pos + rel + 3;
        pos = i;
        if i >= data.len() { break; }
        // Must be delimiter or whitespace after `/JS` (not `/JSLib`)
        if data[i].is_ascii_alphanumeric() { continue; }
        while i < data.len() && data[i].is_ascii_whitespace() { i += 1; }
        let budget = max_one.min(max_total.saturating_sub(*total));
        if budget < 8 { break; }
        match data.get(i) {
            Some(&b'(') => {
                i += 1;
                let (s, next_i) = unescape_pdf_literal(data, i, budget);
                pos = next_i;
                if s.len() >= 8 {
                    *total += s.len();
                    out.push(s);
                    found += 1;
                }
            }
            Some(&b'<') if data.get(i + 1) != Some(&b'<') => {
                i += 1;
                let end = memchr::memchr(b'>', &data[i..]).map_or(data.len(), |x| i + x);
                pos = (end + 1).min(data.len());
                let dec = decode_ascii_hex(&data[i..end], budget);
                if dec.len() >= 8 {
                    *total += dec.len();
                    out.push(dec);
                    found += 1;
                }
            }
            _ => {}
        }
    }
}

/// Strings of `/URI` link actions (literal or hex), decrypted when the document is encrypted
/// with the empty user password: at most `max` strings of at most `max_len` bytes. Only used
/// for URL checks; signature scanning does not see them.
pub(crate) fn uri_strings(data: &[u8], max: usize, max_len: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let finder = memchr::memmem::Finder::new(b"/URI");
    let mut crypt: Option<Option<PdfCrypt>> = None;
    let mut pos = 0usize;
    while pos < data.len() && out.len() < max {
        let Some(rel) = finder.find(&data[pos..]) else { break };
        let at = pos + rel;
        let mut i = at + 4;
        pos = i;
        if data.get(i).is_some_and(|b| b.is_ascii_alphanumeric()) {
            continue;
        }
        while i < data.len() && data[i].is_ascii_whitespace() {
            i += 1;
        }
        let s = match data.get(i) {
            Some(b'(') => {
                let (s, next) = unescape_pdf_literal(data, i + 1, max_len);
                pos = next.max(pos);
                s
            }
            Some(b'<') if data.get(i + 1) != Some(&b'<') => {
                let end = memchr::memchr(b'>', &data[i + 1..]).map_or(data.len(), |x| i + 1 + x);
                pos = end.max(pos);
                decode_ascii_hex(&data[i + 1..end.min(i + 1 + 2 * max_len + 64)], max_len)
            }
            _ => continue,
        };
        let crypt = crypt.get_or_insert_with(|| {
            memchr::memmem::find(data, b"/Encrypt")?;
            encrypt_dict(data).and_then(|d| empty_password_key(data, d)).or_else(|| parse_pdf_encrypt_empty_pw(data))
        });
        let s = match crypt {
            Some(c) => {
                let window_start = at.saturating_sub(4096);
                let window = &data[window_start..at];
                let obj_start = memchr::memmem::rfind(window, b"endobj").map_or(0, |p| p + 6);
                parse_obj_header(&window[obj_start..]).and_then(|(obj, generation)| c.decrypt_stream(&s, obj, generation)).unwrap_or(s)
            }
            None => s,
        };
        if !s.is_empty() {
            out.push(s);
        }
    }
    out
}

fn unescape_pdf_literal(data: &[u8], mut i: usize, max_out: usize) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut depth = 1i32;
    while i < data.len() && out.len() < max_out {
        let b = data[i];
        i += 1;
        match b {
            b'(' => { depth += 1; out.push(b'('); }
            b')' => {
                depth -= 1;
                if depth == 0 { break; }
                out.push(b')');
            }
            b'\\' if i < data.len() => {
                let c = data[i];
                i += 1;
                match c {
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0C),
                    b'(' | b')' | b'\\' => out.push(c),
                    b'\r' => { if data.get(i) == Some(&b'\n') { i += 1; } }
                    b'\n' => {}
                    b'0'..=b'7' => {
                        let mut oct = (c - b'0') as u32;
                        for _ in 0..2 {
                            if let Some(&d @ b'0'..=b'7') = data.get(i) {
                                oct = oct * 8 + (d - b'0') as u32;
                                i += 1;
                            } else { break; }
                        }
                        out.push((oct & 0xFF) as u8);
                    }
                    other => out.push(other),
                }
            }
            other => out.push(other),
        }
    }
    (out, i)
}

fn parse_obj_header(dict: &[u8]) -> Option<(u32, u16)> {
    let obj_pos = memchr::memmem::rfind(dict, b" obj")?;
    let pre = std::str::from_utf8(&dict[..obj_pos]).ok()?;
    let mut toks = pre.split_whitespace().rev();
    let gen_num: u16 = toks.next()?.parse().ok()?;
    let obj_num: u32 = toks.next()?.parse().ok()?;
    Some((obj_num, gen_num))
}

enum PdfCipher {
    Rc4,
    Aes128,
    Aes256,
}

struct PdfCrypt {
    file_key: Vec<u8>,
    cipher: PdfCipher,
}

fn aes256_cbc_decrypt(key: &[u8], iv: &[u8; 16], ct: &[u8], strip_pad: bool) -> Option<Vec<u8>> {
    if ct.is_empty() || ct.len() % 16 != 0 {
        return None;
    }
    let cipher = Aes256::new_from_slice(key).ok()?;
    let mut out = Vec::with_capacity(ct.len());
    let mut prev = *iv;
    for blk in ct.chunks_exact(16) {
        let mut arr = [0u8; 16];
        arr.copy_from_slice(blk);
        let mut block = aes::Block::from(arr);
        cipher.decrypt_block(&mut block);
        for j in 0..16 {
            out.push(block[j] ^ prev[j]);
        }
        prev.copy_from_slice(blk);
    }
    if strip_pad {
        if let Some(&pad) = out.last() {
            if (1..=16).contains(&pad) && out.len() >= pad as usize {
                let n = out.len() - pad as usize;
                out.truncate(n);
            }
        }
    }
    Some(out)
}

impl PdfCrypt {
    fn decrypt_stream(&self, raw: &[u8], obj_num: u32, gen_num: u16) -> Option<Vec<u8>> {
        if matches!(self.cipher, PdfCipher::Aes256) {
            if raw.len() < 32 || raw.len() % 16 != 0 {
                return None;
            }
            let iv: [u8; 16] = raw[..16].try_into().ok()?;
            return aes256_cbc_decrypt(&self.file_key, &iv, &raw[16..], true);
        }
        let mut h = Md5::new();
        h.update(&self.file_key);
        h.update(&obj_num.to_le_bytes()[..3]);
        h.update(&gen_num.to_le_bytes()[..2]);
        if matches!(self.cipher, PdfCipher::Aes128) {
            h.update(b"sAlT");
        }
        let digest = h.finalize();
        let klen = (self.file_key.len() + 5).min(16);
        let obj_key = &digest[..klen];
        match self.cipher {
            PdfCipher::Aes128 => {
                if raw.len() < 32 || raw.len() % 16 != 0 {
                    return None;
                }
                let iv = &raw[..16];
                let cipher = Aes128::new_from_slice(obj_key).ok()?;
                let mut out = Vec::with_capacity(raw.len() - 16);
                let mut prev = [0u8; 16];
                prev.copy_from_slice(iv);
                for blk in raw[16..].chunks_exact(16) {
                    let mut arr = [0u8; 16];
                    arr.copy_from_slice(blk);
                    let mut block = aes::Block::from(arr);
                    cipher.decrypt_block(&mut block);
                    for j in 0..16 {
                        out.push(block[j] ^ prev[j]);
                    }
                    prev.copy_from_slice(blk);
                }
                if let Some(&pad) = out.last() {
                    if (1..=16).contains(&pad) && out.len() >= pad as usize {
                        let n = out.len() - pad as usize;
                        out.truncate(n);
                    }
                }
                Some(out)
            }
            PdfCipher::Rc4 => Some(rc4(obj_key, raw)),
            PdfCipher::Aes256 => unreachable!(),
        }
    }
}

fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s = [0u8; 256];
    for (i, v) in s.iter_mut().enumerate() { *v = i as u8; }
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let mut i = 0u8;
    let mut j = 0u8;
    let mut out = Vec::with_capacity(data.len());
    for &b in data {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[i as usize]);
        s.swap(i as usize, j as usize);
        let k = s[s[i as usize].wrapping_add(s[j as usize]) as usize];
        out.push(b ^ k);
    }
    out
}

/// Attempt to derive the PDF Standard Security Handler encryption key using the empty
/// user password `""` (R=2/3 RC4-40/128 and R=4 AES-128-CBC).
fn parse_pdf_encrypt_empty_pw(data: &[u8]) -> Option<PdfCrypt> {
    // Locate the encryption dictionary (contains `/Filter /Standard` and `/O` and `/P`)
    let std_pos = memchr::memmem::find(data, b"/Standard")?;
    let d_lo = std_pos.saturating_sub(512);
    let d_hi = (std_pos + 1024).min(data.len());
    empty_password_key(data, &data[d_lo..d_hi])
}

/// The encryption dictionary named by the last `/Encrypt` entry (`N G R` or inline), at most
/// 4 KiB. Unlike the window around `/Standard` that stream decryption uses, keys of other
/// objects (`/Rect`, a stream's `/Length`) cannot be taken for `/R` or `/Length`.
fn encrypt_dict(data: &[u8]) -> Option<&[u8]> {
    let p = memchr::memmem::rfind(data, b"/Encrypt")? + 8;
    let after = &data[p..data.len().min(p + 64)];
    let t = after.trim_ascii_start();
    let start = if t.starts_with(b"<<") {
        p + (after.len() - t.len())
    } else {
        let mut it = t.split(|b| b.is_ascii_whitespace()).filter(|w| !w.is_empty());
        let (n, g) = (it.next()?, it.next()?);
        if !n.iter().all(u8::is_ascii_digit) || !g.iter().all(u8::is_ascii_digit) || it.next()?.first() != Some(&b'R') {
            return None;
        }
        let head = [n, b" ", g, b" obj"].concat();
        let mut from = 0;
        loop {
            let at = from + memchr::memmem::find(&data[from..], &head)?;
            if at == 0 || data[at - 1].is_ascii_whitespace() {
                break at;
            }
            from = at + 1;
        }
    };
    let window = &data[start..data.len().min(start + 4096)];
    Some(&window[..memchr::memmem::find(window, b"endobj").unwrap_or(window.len())])
}

/// Empty-password key from the encryption dictionary `edict`.
fn empty_password_key(data: &[u8], edict: &[u8]) -> Option<PdfCrypt> {
    const PAD: [u8; 32] = [
        0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41,
        0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
        0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80,
        0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
    ];

    let parse_int = |key: &[u8]| -> Option<i32> {
        let p = memchr::memmem::find(edict, key)? + key.len();
        let mut i = p;
        while i < edict.len() && edict[i].is_ascii_whitespace() { i += 1; }
        let st = i;
        if edict.get(i) == Some(&b'-') { i += 1; }
        while i < edict.len() && edict[i].is_ascii_digit() { i += 1; }
        std::str::from_utf8(&edict[st..i]).ok()?.parse().ok()
    };
    let parse_bytes = |buf: &[u8], key: &[u8]| -> Option<Vec<u8>> {
        let p = memchr::memmem::find(buf, key)? + key.len();
        let mut i = p;
        while i < buf.len() && buf[i].is_ascii_whitespace() { i += 1; }
        match buf.get(i) {
            Some(&b'<') => {
                let end = memchr::memchr(b'>', &buf[i + 1..])?;
                Some(decode_ascii_hex(&buf[i + 1..i + 1 + end], 128))
            }
            Some(&b'(') => Some(unescape_pdf_literal(buf, i + 1, 128).0),
            _ => None,
        }
    };

    let rev = parse_int(b"/R")?;
    if rev == 5 || rev == 6 {
        // PDF 1.7 ExtLevel 3 (R=5) and PDF 2.0 / ISO 32000-2 (R=6) AES-256 with empty password `""`
        let u_val = parse_bytes(edict, b"/U")?;
        let ue_val = parse_bytes(edict, b"/UE")?;
        if u_val.len() >= 48 && ue_val.len() >= 32 {
            let check = if rev == 5 {
                Sha256::digest(&u_val[32..40]).to_vec()
            } else {
                compute_hash_2b(b"", &u_val[32..40], &[])
            };
            if check.as_slice() == &u_val[..32] {
                let kek = if rev == 5 {
                    Sha256::digest(&u_val[40..48]).to_vec()
                } else {
                    compute_hash_2b(b"", &u_val[40..48], &[])
                };
                if let Some(fk) = aes256_cbc_decrypt(&kek, &[0u8; 16], &ue_val[..32], false) {
                    return Some(PdfCrypt { file_key: fk, cipher: PdfCipher::Aes256 });
                }
            }
        }
        return None;
    }
    if !(2..=4).contains(&rev) {
        return None;
    }
    let perm = parse_int(b"/P")?;
    let o_val = parse_bytes(edict, b"/O")?;
    let u_val = parse_bytes(edict, b"/U")?;
    if o_val.len() < 32 || u_val.len() < 32 {
        return None;
    }
    let key_bits = parse_int(b"/Length").unwrap_or(if rev == 2 { 40 } else { 128 }) as usize;
    let key_len = (key_bits / 8).clamp(5, 16);
    let aes128 = rev == 4 && memchr::memmem::find(edict, b"/AESV2").is_some();

    // Extract first element of trailer `/ID [ <hex> ... ]`
    let id_pos = memchr::memmem::rfind(data, b"/ID")?;
    let id_slice = &data[id_pos..data.len().min(id_pos + 256)];
    let br = memchr::memchr(b'[', id_slice)?;
    let id0 = parse_bytes(&id_slice[br..], b"[")?;

    let mut h = Md5::new();
    h.update(PAD);
    h.update(&o_val[..32]);
    h.update(perm.to_le_bytes());
    h.update(&id0);
    if rev >= 4 && memchr::memmem::find(edict, b"/EncryptMetadata false").is_some() {
        h.update([0xFF, 0xFF, 0xFF, 0xFF]);
    }
    let mut digest = h.finalize();
    if rev >= 3 {
        for _ in 0..50 {
            let mut h2 = Md5::new();
            h2.update(&digest[..key_len]);
            digest = h2.finalize();
        }
    }
    let file_key = digest[..key_len].to_vec();

    // Verify empty password against `/U`!
    let ok = if rev == 2 {
        rc4(&file_key, &PAD) == u_val[..32]
    } else {
        let mut hu = Md5::new();
        hu.update(PAD);
        hu.update(&id0);
        let mut cur = hu.finalize().to_vec();
        for iter in 0..20u8 {
            let tk: Vec<u8> = file_key.iter().map(|&b| b ^ iter).collect();
            cur = rc4(&tk, &cur);
        }
        cur.len() >= 16 && cur[..16] == u_val[..16]
    };
    ok.then_some(PdfCrypt {
        file_key,
        cipher: if aes128 { PdfCipher::Aes128 } else { PdfCipher::Rc4 },
    })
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

/// ISO 32000-2 (PDF 2.0, R=6) Algorithm 2.B key-hardening hash function.
fn compute_hash_2b(password: &[u8], salt: &[u8], u_key: &[u8]) -> Vec<u8> {
    let mut k = {
        let mut h = Sha256::new();
        h.update(password);
        h.update(salt);
        h.update(u_key);
        h.finalize().to_vec()
    };
    let mut round = 0usize;
    let mut e_last = 0u8;
    // Standard requires >= 64 rounds and terminates once round >= 64 + e_last (capped at 512 for safety)
    while round < 512 && (round < 64 || (round - 64) < e_last as usize) {
        let mut k1 = Vec::with_capacity((password.len() + k.len() + u_key.len()) * 64);
        for _ in 0..64 {
            k1.extend_from_slice(password);
            k1.extend_from_slice(&k);
            k1.extend_from_slice(u_key);
        }
        // AES-128-CBC encrypt k1 (no padding — k1.len() is a multiple of 64, hence of 16)
        let Ok(cipher) = Aes128::new_from_slice(&k[..16]) else { break };
        let mut prev = [0u8; 16];
        prev.copy_from_slice(&k[16..32]);
        let mut e = Vec::with_capacity(k1.len());
        for blk in k1.chunks_exact(16) {
            let mut arr = [0u8; 16];
            for j in 0..16 {
                arr[j] = blk[j] ^ prev[j];
            }
            let mut block = aes::Block::from(arr);
            cipher.encrypt_block(&mut block);
            prev.copy_from_slice(&block);
            e.extend_from_slice(&block);
        }
        e_last = *e.last().unwrap_or(&0);
        // First 16 bytes of E interpreted as big-endian uint128 mod 3
        let rem = u128::from_be_bytes(e[..16].try_into().unwrap_or([0u8; 16])) % 3;
        k = match rem {
            0 => Sha256::digest(&e).to_vec(),
            1 => Sha384::digest(&e).to_vec(),
            _ => Sha512::digest(&e).to_vec(),
        };
        round += 1;
    }
    k.truncate(32);
    k
}
