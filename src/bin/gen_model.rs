//! Development tool: builds the byte-pair frequency model (`src/model.bin`)
//! that the compiler uses to pick anchors unlikely to occur in clean files.
//!
//! usage: gen_model OUT FILE_OR_DIR...
//! Output: 256 unigram costs followed by 65536 bigram costs, each the
//! negative log2 probability in 1/8 bits, capped at 255.

use std::io::{Read, Seek, SeekFrom};

const SAMPLE: u64 = 4 << 20;

fn walk(p: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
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

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (out, inputs) = args.split_first().expect("usage: gen_model OUT FILE_OR_DIR...");
    let mut files = Vec::new();
    for i in inputs {
        walk(std::path::Path::new(i), &mut files);
    }
    let mut uni = vec![1u64; 256];
    let mut bi = vec![1u64; 65536];
    let mut total = 0u64;
    for f in &files {
        let Ok(mut fh) = std::fs::File::open(f) else { continue };
        let len = fh.metadata().map(|m| m.len()).unwrap_or(0);
        // sample up to 4 MiB per file, in 4 evenly spaced chunks
        let chunks = if len <= SAMPLE { vec![(0, len)] } else { (0..4).map(|i| (len / 4 * i, SAMPLE / 4)).collect() };
        for (off, n) in chunks {
            let mut buf = vec![0u8; n as usize];
            if fh.seek(SeekFrom::Start(off)).is_err() || fh.read_exact(&mut buf).is_err() {
                continue;
            }
            for w in buf.windows(2) {
                uni[w[0] as usize] += 1;
                bi[((w[0] as usize) << 8) | w[1] as usize] += 1;
            }
            total += n;
        }
    }
    let cost = |p: f64| ((-p.log2() * 8.0).round().clamp(0.0, 255.0)) as u8;
    let usum: u64 = uni.iter().sum();
    let mut model = Vec::with_capacity(256 + 65536);
    model.extend(uni.iter().map(|&c| cost(c as f64 / usum as f64)));
    for a in 0..256 {
        let row = &bi[a * 256..(a + 1) * 256];
        let rsum: u64 = row.iter().sum();
        model.extend(row.iter().map(|&c| cost(c as f64 / rsum as f64)));
    }
    std::fs::write(out, &model).expect("write model");
    eprintln!("model from {} files, {:.0} MiB sampled", files.len(), total as f64 / 1048576.0);
}
