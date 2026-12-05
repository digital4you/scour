//! Development tool: builds the clean-data byte n-gram model (`src/model.bin`) that the
//! compiler uses to estimate how often a byte window occurs in clean files (anchor and
//! logical-signature trigger choice, see `scour::model`).
//!
//! usage: gen_model OUT [N/M:]FILE_OR_DIR...
//!
//! `N/M:` keeps only the files whose path relative to the argument hashes (FNV-1a 64) to a
//! value below N modulo M: `1/2:DIR` is a reproducible half of DIR, `1/16:/usr` a sixteenth.
//! Inputs are read in the order given and, within one argument, in path-hash order; each
//! class stops taking samples once it holds `CLASS_BUDGET` bytes.
//!
//! Every file is unpacked roughly like the scanner does it (zip and gzip members, OLE2 and PDF
//! streams, up to three levels) and every object is sampled (up to 256 KiB, larger objects in
//! four evenly spaced 64 KiB chunks) into the data classes the prefilter scans:
//!   raw  - every object as it is (target 0 and most other targets)
//!   exe  - PE, ELF and Mach-O objects (targets 1, 6, 9)
//!   text - normalized (lowercased) text of text, HTML and mail objects (targets 3, 4, 7)
//! Per class the model holds unigram costs, conditional bigram costs and the most frequent
//! 3-grams and 4-grams with their costs, plus the 4-grams found in the most objects (layout in
//! `scour::model`). A cost is the negative log2 probability of the n-gram at a position (or of
//! an object containing it), in 1/8 bits, capped at 255.
//!
//! The shipped model was built from a reproducible half of each clean corpus the scanner is
//! benchmarked on (tika, cpython and clamav source trees; the other halves stay unseen), then
//! the system's PE DLLs (MinGW runtime), 32-bit libraries and the rest of /usr:
//!
//!   cargo run --release --bin gen_model -- src/model.bin \
//!     1/2:CORPORA/tika 1/2:CORPORA/cpython 1/2:CORPORA/clamav \
//!     /usr/lib/gcc/x86_64-w64-mingw32/13-posix/*.dll \
//!     /usr/lib/gcc/x86_64-w64-mingw32/13-posix/adalib/*.dll \
//!     /usr/x86_64-w64-mingw32/lib/*.dll /usr/lib32 /usr

use scour::filetype::{self, Archive, Kind};
use scour::model::{CLASSES, CLASS_BYTES, DF_ENTRIES, EXE, QUAD_ENTRIES, RAW, TEXT, TRI_ENTRIES};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};

const OBJ_SAMPLE: usize = 256 << 10;
const CHUNK: usize = 64 << 10;
const CLASS_BUDGET: usize = 192 << 20;
const MAX_FILE: u64 = 64 << 20;
const MAX_MEMBER: usize = 32 << 20;
const MAX_DEPTH: u32 = 3;

fn fnv64(b: &[u8]) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for &c in b {
        h ^= c as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn walk(p: &Path, out: &mut Vec<PathBuf>) {
    let Ok(md) = std::fs::symlink_metadata(p) else { return };
    if md.is_dir() {
        if let Ok(rd) = std::fs::read_dir(p) {
            for e in rd.flatten() {
                walk(&e.path(), out);
            }
        }
    } else if md.is_file() && md.len() > 0 {
        out.push(p.to_path_buf());
    }
}

#[derive(Default)]
struct Samples {
    data: Vec<u8>,
    /// End offset of every sampled segment; n-grams never span two segments.
    ends: Vec<usize>,
    /// Number of segments up to the end of every object.
    objects: Vec<usize>,
}

impl Samples {
    fn full(&self) -> bool {
        self.data.len() >= CLASS_BUDGET
    }
    fn add(&mut self, b: &[u8]) {
        if self.full() || b.len() < 4 {
            return;
        }
        if b.len() <= OBJ_SAMPLE {
            self.push(b);
        } else {
            for i in 0..4 {
                let off = (b.len() - CHUNK) / 3 * i;
                self.push(&b[off..off + CHUNK]);
            }
        }
        self.objects.push(self.ends.len());
    }
    fn push(&mut self, b: &[u8]) {
        self.data.extend_from_slice(b);
        self.ends.push(self.data.len());
    }
    fn segment(&self, i: usize) -> &[u8] {
        &self.data[if i == 0 { 0 } else { self.ends[i - 1] }..self.ends[i]]
    }
    fn segments(&self) -> impl Iterator<Item = &[u8]> {
        (0..self.ends.len()).map(|i| self.segment(i))
    }
}

fn zip_members(data: &[u8]) -> Vec<Vec<u8>> {
    let Ok(mut z) = zip::ZipArchive::new(std::io::Cursor::new(data)) else { return Vec::new() };
    let mut out = Vec::new();
    for i in 0..z.len().min(1000) {
        let Ok(f) = z.by_index(i) else { continue };
        let mut buf = Vec::new();
        if f.take(MAX_MEMBER as u64).read_to_end(&mut buf).is_ok() && !buf.is_empty() {
            out.push(buf);
        }
    }
    out
}

fn add_object(s: &mut [Samples; CLASSES], data: &[u8], depth: u32) {
    let kind = filetype::detect(data);
    s[RAW].add(data);
    match kind {
        Kind::Pe | Kind::Elf | Kind::MachO => s[EXE].add(data),
        Kind::Html if !s[TEXT].full() => s[TEXT].add(&filetype::normalize_html(data).nocomment),
        Kind::Mail | Kind::Text if !s[TEXT].full() => s[TEXT].add(&filetype::normalize_text(data)),
        _ => {}
    }
    if depth >= MAX_DEPTH {
        return;
    }
    let children = match filetype::archive(data) {
        Some(Archive::Zip) => zip_members(data),
        Some(Archive::Gzip) => {
            let mut out = Vec::new();
            let _ = flate2::read::MultiGzDecoder::new(data).take(MAX_MEMBER as u64).read_to_end(&mut out);
            vec![out]
        }
        _ => match kind {
            Kind::Ole2 => scour::ole2::extract_streams(data, MAX_MEMBER, 4 * MAX_MEMBER).into_iter().map(|st| st.data).collect(),
            Kind::Pdf => scour::pdf::analyze_pdf(data, MAX_MEMBER, 4 * MAX_MEMBER).streams,
            _ => Vec::new(),
        },
    };
    for c in children {
        if !c.is_empty() {
            add_object(s, &c, depth + 1);
        }
    }
}

fn read_file(p: &Path) -> Option<Vec<u8>> {
    let mut f = std::fs::File::open(p).ok()?;
    let mut buf = Vec::new();
    f.by_ref().take(MAX_FILE).read_to_end(&mut buf).ok()?;
    Some(buf)
}

fn cost(count: u64, total: u64) -> u8 {
    let p = count.max(1) as f64 / total.max(1) as f64;
    (-p.log2() * 8.0).round().clamp(0.0, 255.0) as u8
}

/// The `k` largest counts as (count, key), largest first; ties broken by key for a stable model.
fn top_k(mut v: Vec<(u64, u32)>, k: usize) -> Vec<(u64, u32)> {
    let ord = |a: &(u64, u32), b: &(u64, u32)| b.0.cmp(&a.0).then(a.1.cmp(&b.1));
    if v.len() > k {
        v.select_nth_unstable_by(k - 1, ord);
        v.truncate(k);
    }
    v.sort_unstable_by(ord);
    v
}

fn build_class(s: &Samples, name: &str, out: &mut Vec<u8>) {
    let start = out.len();
    let mut uni = vec![1u64; 256];
    let mut bi = vec![1u64; 65536];
    let mut tri = vec![0u32; 1 << 24];
    let (mut n1, mut n3, mut n4) = (0u64, 0u64, 0u64);
    for seg in s.segments() {
        n1 += seg.len() as u64;
        n3 += seg.len().saturating_sub(2) as u64;
        n4 += seg.len().saturating_sub(3) as u64;
        for (i, &b) in seg.iter().enumerate() {
            uni[b as usize] += 1;
            if let Some(&c) = seg.get(i + 1) {
                bi[((b as usize) << 8) | c as usize] += 1;
                if let Some(&d) = seg.get(i + 2) {
                    let k = ((b as usize) << 16) | ((c as usize) << 8) | d as usize;
                    tri[k] = tri[k].saturating_add(1);
                }
            }
        }
    }
    // unigram and conditional bigram costs
    let usum: u64 = uni.iter().sum();
    out.extend(uni.iter().map(|&c| cost(c, usum)));
    for a in 0..256 {
        let row = &bi[a * 256..(a + 1) * 256];
        let rsum: u64 = row.iter().sum();
        out.extend(row.iter().map(|&c| cost(c, rsum)));
    }
    // most frequent 3-grams
    let all3: Vec<(u64, u32)> = tri.iter().enumerate().filter(|&(_, &c)| c > 0).map(|(k, &c)| (c as u64, k as u32)).collect();
    let n_distinct3 = all3.len();
    let top3 = top_k(all3, TRI_ENTRIES.max(QUAD_ENTRIES));
    let kept3 = &top3[..top3.len().min(TRI_ENTRIES)];
    let mut tri_ents: Vec<u32> = kept3.iter().map(|&(c, k)| (k << 8) | cost(c, n3) as u32).collect();
    tri_ents.sort_unstable();
    let thr3 = kept3.last().map_or(255, |&(c, _)| cost(c, n3));
    // most frequent 4-grams: only 4-grams whose 3-gram prefix is frequent can be among them, so
    // count those exactly and lower the prefix bar until it is below the smallest count kept
    let mut bar = top3.last().map_or(1, |&(c, _)| (c / 16).max(1));
    drop(top3);
    let top4 = loop {
        let mut quad: HashMap<u32, u64> = HashMap::new();
        for seg in s.segments() {
            for w in seg.windows(4) {
                let p = ((w[0] as usize) << 16) | ((w[1] as usize) << 8) | w[2] as usize;
                if tri[p] as u64 >= bar {
                    *quad.entry(u32::from_le_bytes([w[0], w[1], w[2], w[3]])).or_default() += 1;
                }
            }
        }
        let top = top_k(quad.into_iter().map(|(k, c)| (c, k)).collect(), QUAD_ENTRIES);
        let smallest = top.last().map_or(0, |&(c, _)| c);
        if bar <= 1 || (top.len() == QUAD_ENTRIES && smallest >= bar) {
            break top;
        }
        bar = (bar / 8).max(1);
    };
    let thr4 = top4.last().map_or(255, |&(c, _)| cost(c, n4));
    let mut quad_ents: Vec<(u32, u8)> = top4.iter().map(|&(c, k)| (k, cost(c, n4))).collect();
    quad_ents.sort_unstable();
    // widespread 4-grams, by the share of objects containing them: a 4-gram in `dmin` objects
    // occurs at least `dmin` times, so only 4-grams with such a frequent prefix are counted
    let nobj = s.objects.len() as u64;
    let dmin = (nobj / 256).max(4);
    let mut df: HashMap<u32, u32> = HashMap::new();
    let mut keys: Vec<u32> = Vec::new();
    let mut seg = 0;
    for &end in &s.objects {
        keys.clear();
        while seg < end {
            for w in s.segment(seg).windows(4) {
                let p = ((w[0] as usize) << 16) | ((w[1] as usize) << 8) | w[2] as usize;
                if tri[p] as u64 >= dmin {
                    keys.push(u32::from_le_bytes([w[0], w[1], w[2], w[3]]));
                }
            }
            seg += 1;
        }
        keys.sort_unstable();
        keys.dedup();
        for &k in &keys {
            *df.entry(k).or_default() += 1;
        }
    }
    let wide: Vec<(u64, u32)> = df.into_iter().filter(|&(_, c)| c as u64 >= dmin).map(|(k, c)| (c as u64, k)).collect();
    let share = |f: f64| wide.iter().filter(|&&(c, _)| c as f64 >= f * nobj as f64).count();
    let df_stats = format!("{} in >=50% of objects, {} in >=10%, {} in >=1%, {} in >={dmin} objects", share(0.5), share(0.1), share(0.01), wide.len());
    let topdf = top_k(wide, DF_ENTRIES);
    let cut_df = topdf.last().map_or(255, |&(c, _)| cost(c, nobj));
    let mut df_ents: Vec<(u32, u8)> = topdf.iter().map(|&(c, k)| (k, cost(c, nobj))).collect();
    df_ents.sort_unstable();
    for i in 0..TRI_ENTRIES {
        out.extend_from_slice(&tri_ents.get(i).copied().unwrap_or(u32::MAX).to_le_bytes());
    }
    for i in 0..QUAD_ENTRIES {
        out.extend_from_slice(&quad_ents.get(i).map_or(u32::MAX, |e| e.0).to_le_bytes());
    }
    for i in 0..QUAD_ENTRIES {
        out.push(quad_ents.get(i).map_or(255, |e| e.1));
    }
    for i in 0..DF_ENTRIES {
        out.extend_from_slice(&df_ents.get(i).map_or(u32::MAX, |e| e.0).to_le_bytes());
    }
    for i in 0..DF_ENTRIES {
        out.push(df_ents.get(i).map_or(255, |e| e.1));
    }
    out.extend_from_slice(&[thr3, thr4, cut_df, 0]);
    out.extend_from_slice(&(tri_ents.len() as u32).to_le_bytes());
    out.extend_from_slice(&(quad_ents.len() as u32).to_le_bytes());
    out.extend_from_slice(&(df_ents.len() as u32).to_le_bytes());
    assert_eq!(out.len() - start, CLASS_BYTES);

    let shown: Vec<String> = top4
        .iter()
        .take(12)
        .map(|&(c, k)| format!("{} {:.1}", k.to_le_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>(), cost(c, n4) as f64 / 8.0))
        .collect();
    eprintln!(
        "{name}: {nobj} objects, {:.1} MiB, {n_distinct3} distinct 3-grams; 3-gram cut {:.1} bits, 4-gram cut {:.1} bits ({} kept)\n  top 4-grams (bits): {}\n  widespread 4-grams: {df_stats}; {} kept, cut {:.1} bits",
        n1 as f64 / 1048576.0,
        thr3 as f64 / 8.0,
        thr4 as f64 / 8.0,
        top4.len(),
        shown.join(", "),
        df_ents.len(),
        cut_df as f64 / 8.0
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (out, inputs) = args.split_first().expect("usage: gen_model OUT [N/M:]FILE_OR_DIR...");
    let mut samples: [Samples; CLASSES] = Default::default();
    let mut seen = HashSet::new();
    for spec in inputs {
        let (keep, root) = match spec.split_once(':') {
            Some((frac, root)) if frac.contains('/') => {
                let (n, m) = frac.split_once('/').unwrap();
                let (n, m): (u64, u64) = (n.parse().expect("N in N/M"), m.parse().expect("M in N/M"));
                (Some((n, m)), root)
            }
            _ => (None, spec.as_str()),
        };
        let root = Path::new(root);
        let mut files = Vec::new();
        walk(root, &mut files);
        let mut picked: Vec<(u64, PathBuf)> = files
            .into_iter()
            .map(|f| {
                let rel = f.strip_prefix(root).unwrap_or(&f).as_os_str().as_encoded_bytes().to_vec();
                (fnv64(&rel), f)
            })
            .filter(|(h, _)| keep.is_none_or(|(n, m)| h % m < n))
            .collect();
        picked.sort();
        let n = picked.len();
        for (_, f) in picked {
            if samples.iter().all(Samples::full) {
                break;
            }
            if !seen.insert(f.clone()) {
                continue;
            }
            if let Some(data) = read_file(&f) {
                add_object(&mut samples, &data, 0);
            }
        }
        let sizes: Vec<String> = samples.iter().map(|c| format!("{:.1}", c.data.len() as f64 / 1048576.0)).collect();
        eprintln!("{spec}: {n} files selected; class samples now {} MiB (raw, exe, text)", sizes.join(", "));
    }
    let mut model = Vec::with_capacity(CLASSES * CLASS_BYTES);
    for (c, name) in [(RAW, "raw"), (EXE, "exe"), (TEXT, "text")] {
        build_class(&samples[c], name, &mut model);
    }
    std::fs::write(out, &model).expect("write model");
}
