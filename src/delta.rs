//! Delta databases: what a signature update added, so that `scour serve --delta-cache` can
//! revalidate a result cached as clean under the previous database by scanning with the
//! additions alone (see the README, "Delta result cache").
//!
//! An [`InputIndex`] records, for one set of compile inputs, what a delta needs to know about
//! them: a key per detection signature line, the YARA files, the ignore and allow list entries,
//! and the content of every file that shapes how a file is scanned. [`InputIndex::refusal`]
//! decides whether a delta from one set to the next is exact; `compile::compile_delta` builds it.

use crate::compile::{self, CompileOptions};
use anyhow::{bail, Context, Result};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};

/// What a database file kind contributes, by file extension.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Class {
    /// Detection signatures, one per line and independent of each other: a delta holds the
    /// lines that are new.
    Lines,
    /// YARA rules, which may refer to other rules of their file: a delta holds every changed file.
    Yara,
    /// Ignore and allow lists (`.ign`, `.ign2`, `.fp`, `.sfp`): only remove detections, so new
    /// entries are harmless; a removed one refuses the delta. Loaded whole into a delta.
    AllowList,
    /// Phishing lists (`.pdb`, `.wdb`): decide only the phishing findings of mail, which a delta
    /// scan computes from the whole new lists. Loaded whole into a delta; may change.
    Phishing,
    /// Files that shape how a file is scanned or that existing signatures refer to (`.ftm`,
    /// `.cfg`, `.idb`) and every kind not analysed: any change refuses the delta.
    Fixed,
    /// Not read by the compiler (`.info`, `COPYING`).
    Ignored,
}

pub fn class_of(ext: &str) -> Class {
    match ext {
        "hdb" | "hsb" | "hdu" | "hsu" | "mdb" | "msb" | "mdu" | "msu" | "ndb" | "ndu" | "ldb" | "ldu" | "cdb" => Class::Lines,
        "sha256" | "md5" | "sha1" | "csv" | "txt" => Class::Lines,
        "yar" | "yara" => Class::Yara,
        "ign" | "ign2" | "fp" | "sfp" => Class::AllowList,
        "pdb" | "wdb" => Class::Phishing,
        "info" | "COPYING" | "" => Class::Ignored,
        _ => Class::Fixed,
    }
}

/// Key of a detection or list line: its file kind and bytes (without the line end); for hash
/// feeds also the file stem, which names their detections.
pub fn line_key(ext: &str, stem: &str, line: &[u8]) -> u128 {
    let mut h = blake3::Hasher::new();
    h.update(ext.as_bytes());
    h.update(&[0]);
    if matches!(ext, "sha256" | "md5" | "sha1" | "csv" | "txt") {
        h.update(stem.as_bytes());
    }
    h.update(&[0]);
    h.update(line);
    u128::from_le_bytes(h.finalize().as_bytes()[..16].try_into().unwrap())
}

pub fn trim_line(l: &[u8]) -> &[u8] {
    let mut e = l.len();
    while e > 0 && matches!(l[e - 1], b'\n' | b'\r') {
        e -= 1;
    }
    &l[..e]
}

/// Identity of the scour version and compile options: a delta needs both unchanged.
pub fn options_digest(opts: &CompileOptions) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"scour compile options\0");
    h.update(env!("CARGO_PKG_VERSION").as_bytes());
    h.update(crate::db::MAGIC);
    h.update(&[opts.include_pua as u8, opts.skip_yara_indicators as u8]);
    for s in &opts.ignore_sigs {
        h.update(&(s.len() as u64).to_le_bytes());
        h.update(s.as_bytes());
    }
    *h.finalize().as_bytes()
}

const INDEX_MAGIC: &[u8; 8] = b"SCIDX\x01\0\0";

/// What a delta needs to know about one set of compile inputs.
#[derive(Default)]
pub struct InputIndex {
    /// Content identifier of the database compiled from these inputs (`compile::input_id`).
    pub id: [u8; 32],
    /// [`options_digest`] of the compile.
    pub opts: [u8; 32],
    /// Sorted keys of the detection signature lines ([`Class::Lines`]).
    pub lines: Vec<u128>,
    /// Sorted keys of the ignore and allow list lines ([`Class::AllowList`]).
    pub allow: Vec<u128>,
    /// Sorted BLAKE3 hashes of the YARA files.
    pub yara: Vec<[u8; 32]>,
    /// Sorted (member name, BLAKE3) of the [`Class::Fixed`] files.
    pub fixed: Vec<(String, [u8; 32])>,
}

impl InputIndex {
    /// Read every input as `compile` does and index it.
    pub fn build(files: &[PathBuf], opts: &CompileOptions) -> Result<InputIndex> {
        let mut ix = InputIndex { id: compile::input_id(files, opts)?, opts: options_digest(opts), ..Default::default() };
        for p in files {
            compile::visit_input(p, true, &mut |name, r| ix.add_member(name, r)).with_context(|| format!("indexing {}", p.display()))?;
        }
        ix.lines.sort_unstable();
        ix.lines.dedup();
        ix.allow.sort_unstable();
        ix.allow.dedup();
        ix.yara.sort_unstable();
        ix.fixed.sort();
        Ok(ix)
    }

    fn add_member(&mut self, name: &str, r: &mut dyn BufRead) -> Result<()> {
        let path = Path::new(name);
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        match class_of(ext) {
            Class::Lines | Class::AllowList => {
                let into = if class_of(ext) == Class::Lines { &mut self.lines } else { &mut self.allow };
                let mut buf = Vec::new();
                while r.read_until(b'\n', &mut buf)? > 0 {
                    let l = trim_line(&buf);
                    if !l.is_empty() {
                        into.push(line_key(ext, stem, l));
                    }
                    buf.clear();
                }
            }
            Class::Yara | Class::Fixed => {
                let mut h = blake3::Hasher::new();
                std::io::copy(r, &mut h)?;
                let hash = *h.finalize().as_bytes();
                if class_of(ext) == Class::Yara {
                    self.yara.push(hash);
                } else {
                    self.fixed.push((name.to_string(), hash));
                }
            }
            Class::Phishing | Class::Ignored => {}
        }
        Ok(())
    }

    /// Why a delta from these inputs (`self`) to `new` would not be exact, or `None`.
    pub fn refusal(&self, new: &InputIndex) -> Option<String> {
        if self.opts != new.opts {
            return Some("the scour version or the compile options changed".into());
        }
        if self.fixed != new.fixed {
            let name = |v: &[(String, [u8; 32])], n: &String| v.iter().any(|(m, _)| m == n);
            for (n, h) in &self.fixed {
                match new.fixed.iter().find(|(m, _)| m == n) {
                    None => return Some(format!("{n} was removed (file type rules, engine configuration, icon groups and unanalysed kinds must not change)")),
                    Some((_, g)) if g != h => return Some(format!("{n} changed (file type rules, engine configuration, icon groups and unanalysed kinds must not change)")),
                    _ => {}
                }
            }
            let added = new.fixed.iter().find(|(n, _)| !name(&self.fixed, n)).map_or("a file", |(n, _)| n.as_str());
            return Some(format!("{added} was added (file type rules, engine configuration, icon groups and unanalysed kinds must not change)"));
        }
        let removed = self.allow.iter().filter(|k| new.allow.binary_search(k).is_err()).count();
        if removed > 0 {
            return Some(format!("{removed} entr{} removed from an ignore or allow list (.ign/.ign2/.fp/.sfp)", if removed == 1 { "y was" } else { "ies were" }));
        }
        None
    }

    pub fn write(&self, path: &Path) -> Result<()> {
        let mut b = Vec::with_capacity(112 + self.lines.len() * 16 + self.allow.len() * 16 + self.yara.len() * 32);
        b.extend_from_slice(INDEX_MAGIC);
        b.extend_from_slice(&self.id);
        b.extend_from_slice(&self.opts);
        for n in [self.lines.len(), self.allow.len(), self.yara.len(), self.fixed.len()] {
            b.extend_from_slice(&(n as u64).to_le_bytes());
        }
        for k in self.lines.iter().chain(&self.allow) {
            b.extend_from_slice(&k.to_le_bytes());
        }
        for h in &self.yara {
            b.extend_from_slice(h);
        }
        for (n, h) in &self.fixed {
            b.extend_from_slice(&(n.len() as u32).to_le_bytes());
            b.extend_from_slice(n.as_bytes());
            b.extend_from_slice(h);
        }
        let sum = blake3::hash(&b);
        b.extend_from_slice(sum.as_bytes());
        let mut f = std::fs::File::create(path).with_context(|| format!("creating {}", path.display()))?;
        f.write_all(&b)?;
        f.sync_all()?;
        Ok(())
    }

    pub fn read(path: &Path) -> Result<InputIndex> {
        let mut b = Vec::new();
        BufReader::new(std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?).read_to_end(&mut b)?;
        if b.len() < 136 || &b[..8] != INDEX_MAGIC {
            bail!("{}: not a scour input index", path.display());
        }
        let (body, sum) = b.split_at(b.len() - 32);
        if blake3::hash(body).as_bytes() != sum {
            bail!("{}: checksum mismatch", path.display());
        }
        let mut ix = InputIndex { id: body[8..40].try_into()?, opts: body[40..72].try_into()?, ..Default::default() };
        let n = |i: usize| u64::from_le_bytes(body[72 + i * 8..80 + i * 8].try_into().unwrap()) as usize;
        let (nl, na, ny, nf) = (n(0), n(1), n(2), n(3));
        let mut pos = 104usize;
        let mut take = |len: usize| -> Result<&[u8]> {
            let end = pos.checked_add(len).filter(|&e| e <= body.len()).context("truncated input index")?;
            let s = &body[pos..end];
            pos = end;
            Ok(s)
        };
        for _ in 0..nl {
            ix.lines.push(u128::from_le_bytes(take(16)?.try_into()?));
        }
        for _ in 0..na {
            ix.allow.push(u128::from_le_bytes(take(16)?.try_into()?));
        }
        for _ in 0..ny {
            ix.yara.push(take(32)?.try_into()?);
        }
        for _ in 0..nf {
            let l = u32::from_le_bytes(take(4)?.try_into()?) as usize;
            let name = String::from_utf8(take(l)?.to_vec()).context("bad name in input index")?;
            ix.fixed.push((name, take(32)?.try_into()?));
        }
        if pos != body.len() || !ix.lines.is_sorted() || !ix.allow.is_sorted() || !ix.yara.is_sorted() {
            bail!("{}: corrupt input index", path.display());
        }
        Ok(ix)
    }
}

/// The delta database next to the database `db` (`DB.delta`), and the index of the inputs `db`
/// was compiled from (`DB.inputs`).
pub fn delta_path(db: &Path) -> PathBuf {
    let mut s = db.as_os_str().to_owned();
    s.push(".delta");
    PathBuf::from(s)
}

pub fn index_path(db: &Path) -> PathBuf {
    let mut s = db.as_os_str().to_owned();
    s.push(".inputs");
    PathBuf::from(s)
}
