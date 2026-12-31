//! `scour sim-compile`: known-bad similarity values from local lists into a [`super::db`] file.
//!
//! Formats (`NAME:FORMAT:FILE`; blank lines and lines starting with `#` are skipped):
//! - `imphash`: an import hash (32 hex digits, optionally `:SIZE`), then an optional label;
//! - `clamav-imp`: ClamAV `.imp` lines `MD5:SIZE:NAME` (`SIZE` may be `*`);
//! - `tlsh`: a TLSH digest (`T1` + 70 hex digits, or the 70 digits alone), then an optional label;
//! - `ssdeep`: an ssdeep digest `BLOCKSIZE:PART1:PART2`, then an optional label (ssdeep's own
//!   `DIGEST,"FILE"` output lines are accepted, the file name becoming the label);
//! - `malwarebazaar-csv`: the CSV layout of MalwareBazaar's exports, quoted fields, one sample per
//!   row with up to all three values; columns are taken from the (commented) header line when
//!   it names them, else the export order `first_seen_utc, sha256_hash, md5_hash, sha1_hash,
//!   reporter, file_name, file_type_guess, mime_type, signature, clamav, vtpercent, imphash,
//!   ssdeep, tlsh`; used: `sha256_hash` (the sample), `signature` (the label), `imphash`,
//!   `tlsh`, `ssdeep`; `n/a` and empty values are skipped.
//!
//! A label is cut to 64 characters of `A-Z a-z 0-9 . _ -` (others become `_`); without one the
//! feed name is used. Values on the exclusion list (built-in generic import hashes, `--exclude`
//! files) are dropped and counted.

use super::db::{self, FeedInfo, Info};
use super::{imphash, ssdeep, tlsh};
use anyhow::{bail, Context, Result};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Import hashes too generic to mean anything: an import table without functions, and the
/// single import of every .NET executable / library (`mscoree._CorExeMain`, `_CorDllMain`).
pub const DEFAULT_EXCLUDE: &[(&str, &str)] = &[
    ("d41d8cd98f00b204e9800998ecf8427e", "import table without functions (MD5 of the empty string)"),
    ("f34d5f2d4577ed6d9ceec516c1f5a744", ".NET executable: mscoree._corexemain only"),
    ("dae02f32a21e03ce65412f6e56942daa", ".NET library: mscoree._cordllmain only"),
];
const MAX_LINE: usize = 64 << 10;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Format {
    Imphash,
    ClamavImp,
    Tlsh,
    Ssdeep,
    MalwareBazaarCsv,
}

impl Format {
    pub fn parse(s: &str) -> Result<Format> {
        Ok(match s {
            "imphash" => Format::Imphash,
            "clamav-imp" => Format::ClamavImp,
            "tlsh" => Format::Tlsh,
            "ssdeep" => Format::Ssdeep,
            "malwarebazaar-csv" => Format::MalwareBazaarCsv,
            _ => bail!("unknown format {s:?} (imphash, clamav-imp, tlsh, ssdeep, malwarebazaar-csv)"),
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Format::Imphash => "imphash",
            Format::ClamavImp => "clamav-imp",
            Format::Tlsh => "tlsh",
            Format::Ssdeep => "ssdeep",
            Format::MalwareBazaarCsv => "malwarebazaar-csv",
        }
    }
}

pub struct FeedSpec {
    pub name: String,
    pub format: Format,
    pub path: PathBuf,
}

impl FeedSpec {
    pub fn parse(arg: &str) -> Result<FeedSpec> {
        let mut it = arg.splitn(3, ':');
        let (name, format, path) = match (it.next(), it.next(), it.next()) {
            (Some(n), Some(f), Some(p)) if !p.is_empty() => (n, f, p),
            _ => bail!("{arg:?}: expected NAME:FORMAT:FILE"),
        };
        if name.is_empty() || name.len() > 64 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
            bail!("{arg:?}: feed name must be 1-64 characters of A-Z a-z 0-9 . _ -");
        }
        Ok(FeedSpec { name: name.to_string(), format: Format::parse(format)?, path: PathBuf::from(path) })
    }
}

pub struct CompileOptions {
    pub feeds: Vec<FeedSpec>,
    pub exclude_files: Vec<PathBuf>,
    pub default_exclude: bool,
}

/// A value read from a list.
pub enum Value {
    Imp([u8; 16], u32),
    Tlsh(tlsh::Tlsh),
    Ssdeep(ssdeep::Digest),
}

/// Label as stored: cut and restricted to a safe character set; empty stays empty.
pub fn clean_label(s: &str) -> String {
    let s = s.trim().trim_matches('"').trim();
    s.chars().take(64).map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') { c } else { '_' }).collect()
}

fn parse_md5(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

fn parse_imp(tok: &str) -> Option<([u8; 16], u32)> {
    let (h, size) = match tok.split_once(':') {
        Some((h, "*")) => (h, db::ANY_SIZE),
        Some((h, s)) => (h, s.parse::<u32>().ok().filter(|&n| n != db::ANY_SIZE)?),
        None => (tok, db::ANY_SIZE),
    };
    Some((parse_md5(&h.to_ascii_lowercase())?, size))
}

/// One value of a plain list line: (value, label), or the reason it was skipped.
fn parse_plain(format: Format, line: &str) -> Result<(Value, String), &'static str> {
    let line = line.trim();
    match format {
        Format::ClamavImp => {
            let mut f = line.splitn(3, ':');
            let (h, sz, name) = (f.next().unwrap_or(""), f.next().ok_or("malformed")?, f.next().unwrap_or(""));
            let (md5, size) = parse_imp(&format!("{h}:{sz}")).ok_or("malformed")?;
            Ok((Value::Imp(md5, size), clean_label(name)))
        }
        Format::Ssdeep => {
            let (tok, rest) = match line.split_once(',') {
                Some((t, r)) => (t, r.trim().trim_matches('"').rsplit('/').next().unwrap_or("")),
                None => line.split_once(char::is_whitespace).unwrap_or((line, "")),
            };
            let d = ssdeep::Digest::parse(tok).ok_or("malformed")?;
            if !ssdeep::comparable(&d) {
                return Err("too-short");
            }
            Ok((Value::Ssdeep(d), clean_label(rest)))
        }
        _ => {
            let (tok, rest) = line.split_once(|c: char| c.is_whitespace() || c == ',').unwrap_or((line, ""));
            let v = if format == Format::Imphash {
                let (m, s) = parse_imp(tok).ok_or("malformed")?;
                Value::Imp(m, s)
            } else {
                Value::Tlsh(tlsh::Tlsh::parse(tok).ok_or("malformed")?)
            };
            Ok((v, clean_label(rest)))
        }
    }
}

/// Split one CSV line with `"`-quoted fields (`""` inside quotes is a quote).
fn csv_fields(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out.into_iter().map(|f| f.trim().to_string()).collect()
}

const MB_DEFAULT_COLUMNS: &[&str] = &[
    "first_seen_utc", "sha256_hash", "md5_hash", "sha1_hash", "reporter", "file_name", "file_type_guess", "mime_type", "signature", "clamav", "vtpercent", "imphash", "ssdeep", "tlsh",
];

/// A parsed list: values with label and sample SHA-256, lines read, skipped lines by reason.
pub struct Parsed {
    pub values: Vec<(Value, String, Option<[u8; 32]>)>,
    pub lines: u64,
    pub skipped: Vec<(String, u64)>,
}

pub fn parse_feed(format: Format, r: &mut impl BufRead) -> Result<Parsed> {
    let mut p = Parsed { values: Vec::new(), lines: 0, skipped: Vec::new() };
    let skip = |p: &mut Parsed, why: &str| match p.skipped.iter_mut().find(|(r, _)| r == why) {
        Some((_, n)) => *n += 1,
        None => p.skipped.push((why.to_string(), 1)),
    };
    let mut cols: Option<HashMap<String, usize>> = None;
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = std::io::Read::take(&mut *r, MAX_LINE as u64 + 1).read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        p.lines += 1;
        if buf.len() > MAX_LINE && buf.last() != Some(&b'\n') {
            skip(&mut p, "too-long");
            // Discard the rest of the line.
            let mut rest = Vec::new();
            r.read_until(b'\n', &mut rest)?;
            continue;
        }
        let line = String::from_utf8_lossy(&buf);
        let line = line.trim_end_matches(['\r', '\n']).trim_start_matches('\u{feff}');
        let t = line.trim();
        if format == Format::MalwareBazaarCsv {
            let header = t.trim_start_matches('#').trim();
            if t.is_empty() || t.starts_with('#') && !header.contains("sha256_hash") {
                continue;
            }
            if header.contains("sha256_hash") && cols.is_none() {
                cols = Some(csv_fields(header).into_iter().enumerate().map(|(i, c)| (c.trim_matches('"').to_string(), i)).collect());
                continue;
            }
            let c = cols.get_or_insert_with(|| MB_DEFAULT_COLUMNS.iter().enumerate().map(|(i, c)| (c.to_string(), i)).collect());
            let f = csv_fields(t);
            let get = |name: &str| c.get(name).and_then(|&i| f.get(i)).map(|s| s.as_str()).filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("n/a"));
            let sha = get("sha256_hash").and_then(|s| {
                let mut out = [0u8; 32];
                (s.len() == 64).then_some(())?;
                for (i, o) in out.iter_mut().enumerate() {
                    *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
                }
                Some(out)
            });
            let label = clean_label(get("signature").unwrap_or(""));
            let mut any = false;
            if let Some(v) = get("imphash") {
                match parse_md5(&v.to_ascii_lowercase()) {
                    Some(m) => {
                        p.values.push((Value::Imp(m, db::ANY_SIZE), label.clone(), sha));
                        any = true;
                    }
                    None => skip(&mut p, "malformed-imphash"),
                }
            }
            if let Some(v) = get("tlsh") {
                match tlsh::Tlsh::parse(v) {
                    Some(d) => {
                        p.values.push((Value::Tlsh(d), label.clone(), sha));
                        any = true;
                    }
                    None => skip(&mut p, "malformed-tlsh"),
                }
            }
            if let Some(v) = get("ssdeep") {
                match ssdeep::Digest::parse(v) {
                    Some(d) if ssdeep::comparable(&d) => {
                        p.values.push((Value::Ssdeep(d), label.clone(), sha));
                        any = true;
                    }
                    Some(_) => skip(&mut p, "ssdeep-too-short"),
                    None => skip(&mut p, "malformed-ssdeep"),
                }
            }
            if !any {
                skip(&mut p, "no-value");
            }
            continue;
        }
        if t.is_empty() || t.starts_with('#') || format == Format::Ssdeep && t.starts_with("ssdeep,") {
            continue;
        }
        match parse_plain(format, t) {
            Ok((v, label)) => p.values.push((v, label, None)),
            Err(why) => skip(&mut p, why),
        }
    }
    Ok(p)
}

/// Values to drop: lower-case import-hash MD5s, TLSH digests and ssdeep digests as printed.
pub fn load_exclusions(opts: &CompileOptions) -> Result<HashSet<String>> {
    let mut set = HashSet::new();
    if opts.default_exclude {
        set.extend(DEFAULT_EXCLUDE.iter().map(|(h, _)| h.to_string()));
    }
    for f in &opts.exclude_files {
        let text = std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?;
        for line in text.lines() {
            let t = line.split('#').next().unwrap_or("").trim();
            let tok = t.split_whitespace().next().unwrap_or("");
            if tok.is_empty() {
                continue;
            }
            if let Some((m, _)) = parse_imp(tok) {
                set.insert(crate::cvd::hex(&m));
            } else if let Some(d) = tlsh::Tlsh::parse(tok) {
                set.insert(d.to_hex());
            } else if let Some(d) = ssdeep::Digest::parse(tok) {
                set.insert(d.to_string());
            } else {
                bail!("{}: {tok:?} is not an import hash, TLSH or ssdeep digest", f.display());
            }
        }
    }
    Ok(set)
}

fn mtime_secs(md: &std::fs::Metadata) -> i64 {
    md.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs() as i64)
}

pub struct Compiled {
    pub info: Info,
    pub lines: Vec<u64>,
    pub samples: usize,
    pub imp: usize,
    pub tlsh: usize,
    pub ssdeep: usize,
    pub postings: usize,
    pub bytes: u64,
}

#[derive(PartialEq, Eq, Hash, Clone)]
struct SampleKey {
    feed: u16,
    label: String,
    sha: Option<[u8; 32]>,
}

#[optimize(size)]
pub fn compile(opts: &CompileOptions, out: &Path) -> Result<Compiled> {
    if opts.feeds.is_empty() {
        bail!("no lists given (NAME:FORMAT:FILE)");
    }
    if opts.feeds.len() > db::MAX_FEEDS {
        bail!("too many lists (at most {})", db::MAX_FEEDS);
    }
    let exclude = load_exclusions(opts)?;
    let built = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    let mut info = Info { built, ..Info::default() };
    let mut lines = Vec::new();
    let mut samples: Vec<SampleKey> = Vec::new();
    let mut sample_ix: HashMap<SampleKey, u32> = HashMap::new();
    let mut strings: Vec<u8> = Vec::new();
    let mut label_off: HashMap<String, u32> = HashMap::new();
    let mut imp: Vec<([u8; 16], u32, u32)> = Vec::new();
    let mut tl: Vec<(tlsh::Tlsh, u32)> = Vec::new();
    let mut ss: Vec<(ssdeep::Digest, u32)> = Vec::new();
    let mut excluded = [0u64; 3];
    let mut seen: HashSet<(String, u32)> = HashSet::new();
    for (fi, spec) in opts.feeds.iter().enumerate() {
        if info.feeds.iter().any(|f| f.name == spec.name) {
            bail!("list name {:?} given twice", spec.name);
        }
        let f = std::fs::File::open(&spec.path).with_context(|| format!("opening {}", spec.path.display()))?;
        let md = f.metadata()?;
        let mut r = std::io::BufReader::with_capacity(1 << 20, f);
        let parsed = parse_feed(spec.format, &mut r).with_context(|| format!("reading {}", spec.path.display()))?;
        let mut entries = 0u64;
        for (v, label, sha) in parsed.values {
            let label = if label.is_empty() { spec.name.clone() } else { label };
            let key = SampleKey { feed: fi as u16, label: label.clone(), sha };
            let si = match sample_ix.get(&key) {
                Some(&i) => i,
                None => {
                    let i = samples.len() as u32;
                    if !label_off.contains_key(&label) {
                        label_off.insert(label.clone(), strings.len() as u32);
                        strings.extend_from_slice(label.as_bytes());
                        strings.push(0);
                    }
                    samples.push(key.clone());
                    sample_ix.insert(key, i);
                    i
                }
            };
            let (text, kind) = match &v {
                Value::Imp(m, _) => (crate::cvd::hex(m), 0),
                Value::Tlsh(t) => (t.to_hex(), 1),
                Value::Ssdeep(d) => (d.to_string(), 2),
            };
            if exclude.contains(&text) {
                excluded[kind] += 1;
                continue;
            }
            if !seen.insert((text, si)) {
                continue;
            }
            entries += 1;
            match v {
                Value::Imp(m, s) => imp.push((m, s, si)),
                Value::Tlsh(t) => tl.push((t, si)),
                Value::Ssdeep(d) => ss.push((d, si)),
            }
        }
        lines.push(parsed.lines);
        info.feeds.push(FeedInfo {
            name: spec.name.clone(),
            format: spec.format.name().to_string(),
            entries,
            mtime: mtime_secs(&md),
            size: md.len(),
            skipped: parsed.skipped,
        });
    }
    for (k, n) in ["imphash", "tlsh", "ssdeep"].iter().zip(excluded) {
        if n > 0 {
            info.excluded.push((k.to_string(), n));
        }
    }
    if ss.len() as u64 >= db::MAX_SSDEEP {
        bail!("too many ssdeep digests ({}; at most {})", ss.len(), db::MAX_SSDEEP - 1);
    }
    imp.sort_unstable();
    let bucket = |t: &tlsh::Tlsh| (t.lvalue as usize) << 8 | (t.q1 as usize) << 4 | t.q2 as usize;
    tl.sort_by_key(|(t, s)| (bucket(t), *s));
    // ssdeep strings and postings.
    let mut sent: Vec<(u32, u8, u8, u8, u32)> = Vec::with_capacity(ss.len());
    let mut keys: Vec<(u64, u32)> = Vec::new();
    let mut tmp = Vec::new();
    for (i, (d, si)) in ss.iter().enumerate() {
        let off = strings.len() as u32;
        strings.extend_from_slice(d.part1.as_bytes());
        strings.extend_from_slice(d.part2.as_bytes());
        let exp = (d.block_size / 3).trailing_zeros() as u8;
        sent.push((*si, exp, d.part1.len() as u8, d.part2.len() as u8, off));
        tmp.clear();
        let p1 = ssdeep::eliminate_sequences(d.part1.as_bytes());
        db::part_keys(exp, &p1, &mut tmp);
        if exp < 30 {
            db::part_keys(exp + 1, &ssdeep::eliminate_sequences(d.part2.as_bytes()), &mut tmp);
        }
        tmp.push(db::gram_key(exp, &p1, true));
        tmp.sort_unstable();
        tmp.dedup();
        keys.extend(tmp.iter().map(|&k| (k, i as u32)));
    }
    if strings.len() as u64 >= u32::MAX as u64 {
        bail!("string block too large");
    }
    let nb = if ss.is_empty() { 0usize } else { (keys.len() / 8).max(1).next_power_of_two() };
    let mut sdir = vec![0u32; if nb > 0 { nb + 1 } else { 0 }];
    let mut post = vec![0u32; keys.len()];
    if nb > 0 {
        for &(k, _) in &keys {
            sdir[(k & (nb as u64 - 1)) as usize + 1] += 1;
        }
        for i in 1..=nb {
            sdir[i] += sdir[i - 1];
        }
        let mut fill = sdir.clone();
        keys.sort_unstable_by_key(|&(k, e)| ((k & (nb as u64 - 1)), e));
        for &(k, e) in &keys {
            let b = (k & (nb as u64 - 1)) as usize;
            post[fill[b] as usize] = (((k >> 56) as u32) << 24) | e;
            fill[b] += 1;
        }
    }
    let compiled_counts = (samples.len(), imp.len(), tl.len(), ss.len(), post.len());
    let bytes = write_db(out, &info, &samples, &label_off, &imp, &tl, &sent, nb, &sdir, &post, &strings)?;
    Ok(Compiled { info, lines, samples: compiled_counts.0, imp: compiled_counts.1, tlsh: compiled_counts.2, ssdeep: compiled_counts.3, postings: compiled_counts.4, bytes })
}

#[allow(clippy::too_many_arguments)]
fn write_db(
    out: &Path,
    info: &Info,
    samples: &[SampleKey],
    label_off: &HashMap<String, u32>,
    imp: &[([u8; 16], u32, u32)],
    tl: &[(tlsh::Tlsh, u32)],
    sent: &[(u32, u8, u8, u8, u32)],
    nb: usize,
    sdir: &[u32],
    post: &[u32],
    strings: &[u8],
) -> Result<u64> {
    let text = info.to_text();
    let mut header = [0u8; db::HEADER_LEN];
    header[..8].copy_from_slice(db::MAGIC);
    header[8..12].copy_from_slice(&db::VERSION.to_le_bytes());
    for (i, v) in [samples.len(), imp.len(), tl.len(), sent.len(), post.len(), nb].iter().enumerate() {
        header[16 + 8 * i..24 + 8 * i].copy_from_slice(&(*v as u64).to_le_bytes());
    }
    header[64..72].copy_from_slice(&info.built.to_le_bytes());
    header[72..80].copy_from_slice(&(strings.len() as u64).to_le_bytes());
    header[80..88].copy_from_slice(&(text.len() as u64).to_le_bytes());
    let dir = out.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let fname = out.file_name().context("output path has no file name")?.to_string_lossy();
    let tmp = dir.join(format!(".{fname}.tmp-{}", std::process::id()));
    let res = (|| -> Result<u64> {
        let file = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
        struct Out {
            w: std::io::BufWriter<std::fs::File>,
            hasher: blake3::Hasher,
            pos: u64,
        }
        impl Out {
            fn put(&mut self, b: &[u8]) -> std::io::Result<()> {
                self.hasher.update(b);
                self.pos += b.len() as u64;
                self.w.write_all(b)
            }
            fn pad8(&mut self) -> std::io::Result<()> {
                let n = (db::align8(self.pos) - self.pos) as usize;
                self.put(&[0u8; 8][..n])
            }
        }
        let mut o = Out { w: std::io::BufWriter::with_capacity(1 << 20, file), hasher: blake3::Hasher::new(), pos: db::HEADER_LEN as u64 };
        o.hasher.update(&header[..96]);
        o.w.write_all(&header)?;
        for s in samples {
            let mut rec = [0u8; db::SAMPLE_LEN];
            if let Some(h) = s.sha {
                rec[..32].copy_from_slice(&h);
                rec[38] = 1;
            }
            rec[32..36].copy_from_slice(&label_off[&s.label].to_le_bytes());
            rec[36..38].copy_from_slice(&s.feed.to_le_bytes());
            o.put(&rec)?;
        }
        for (m, size, s) in imp {
            o.put(m)?;
            o.put(&size.to_le_bytes())?;
            o.put(&s.to_le_bytes())?;
        }
        if !tl.is_empty() {
            let mut dir = vec![0u32; db::TLSH_BUCKETS + 1];
            for (t, _) in tl {
                dir[((t.lvalue as usize) << 8 | (t.q1 as usize) << 4 | t.q2 as usize) + 1] += 1;
            }
            for i in 1..dir.len() {
                dir[i] += dir[i - 1];
            }
            for v in &dir {
                o.put(&v.to_le_bytes())?;
            }
            o.pad8()?;
            for (t, s) in tl {
                let p = tlsh::Planes::from_code(&t.code);
                o.put(&[t.checksum, t.lvalue, t.q1 << 4 | t.q2, 0])?;
                o.put(&s.to_le_bytes())?;
                o.put(&p.hi.to_le_bytes())?;
                o.put(&p.lo.to_le_bytes())?;
            }
        }
        for &(s, exp, l1, l2, off) in sent {
            o.put(&s.to_le_bytes())?;
            o.put(&[exp, l1, l2, 0])?;
            o.put(&off.to_le_bytes())?;
        }
        for v in sdir {
            o.put(&v.to_le_bytes())?;
        }
        for v in post {
            o.put(&v.to_le_bytes())?;
        }
        o.pad8()?;
        o.put(strings)?;
        o.put(text.as_bytes())?;
        let digest = o.hasher.finalize();
        let mut file = o.w.into_inner().map_err(|e| e.into_error())?;
        file.seek(SeekFrom::Start(96))?;
        file.write_all(digest.as_bytes())?;
        file.sync_all()?;
        Ok(file.metadata()?.len())
    })();
    match res {
        Ok(n) => {
            std::fs::rename(&tmp, out).with_context(|| format!("renaming {} to {}", tmp.display(), out.display()))?;
            Ok(n)
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Human-readable compile summary for stderr.
pub fn summary(c: &Compiled, out: &str) -> String {
    let mut s = String::from("Lists:\n");
    for (f, lines) in c.info.feeds.iter().zip(&c.lines) {
        let skipped: u64 = f.skipped.iter().map(|(_, n)| n).sum();
        s.push_str(&format!("  {} ({}): {lines} lines, {} entries, {skipped} skipped", f.name, f.format, f.entries));
        if !f.skipped.is_empty() {
            let r: Vec<String> = f.skipped.iter().map(|(k, n)| format!("{k} {n}")).collect();
            s.push_str(&format!(" ({})", r.join(", ")));
        }
        s.push('\n');
    }
    if !c.info.excluded.is_empty() {
        let r: Vec<String> = c.info.excluded.iter().map(|(k, n)| format!("{k} {n}")).collect();
        s.push_str(&format!("Excluded values dropped: {}\n", r.join(", ")));
    }
    s.push_str(&format!(
        "Wrote {out}: {} import hashes, {} TLSH, {} ssdeep ({} index keys), {} samples, {:.1} MiB\n",
        c.imp,
        c.tlsh,
        c.ssdeep,
        c.postings,
        c.samples,
        c.bytes as f64 / 1048576.0
    ));
    s
}

/// The built-in exclusion list, for `scour sim-compile --list-defaults`.
pub fn defaults_text() -> String {
    let mut s = String::from("# Built-in exclusions (dropped unless --no-default-exclude): generic import hashes\n");
    for (h, why) in DEFAULT_EXCLUDE {
        s.push_str(&format!("{h}  # {why}\n"));
    }
    s
}

/// Fuzz entry point: list parsing of every format must not panic.
pub fn fuzz_lists(data: &[u8]) {
    for f in [Format::Imphash, Format::ClamavImp, Format::Tlsh, Format::Ssdeep, Format::MalwareBazaarCsv] {
        let _ = parse_feed(f, &mut std::io::Cursor::new(data));
    }
    let _ = imphash::imphash(data);
    let _ = super::tlsh::hash(data);
    let _ = super::ssdeep::hash(data);
    let _ = db::validate(data);
    // Digest pairs from text lines: parsing and comparison must stay bounded on any input.
    let text = String::from_utf8_lossy(&data[..data.len().min(64 << 10)]);
    let (mut t, mut s) = (Vec::new(), Vec::new());
    for w in text.split_whitespace().take(64) {
        t.extend(super::tlsh::Tlsh::parse(w));
        s.extend(super::ssdeep::Digest::parse(w));
    }
    for (a, b) in t.iter().zip(t.iter().rev()) {
        let _ = a.distance(b, true);
    }
    for (a, b) in s.iter().zip(s.iter().rev()) {
        let _ = super::ssdeep::compare(a, b);
    }
}
