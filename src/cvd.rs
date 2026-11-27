//! Reading ClamAV signature databases: .cvd (gzip tar), .cld (tar or gzip tar)
//! and loose signature files in a directory, streamed with low memory overhead.

use anyhow::{bail, Context, Result};
use flate2::read::GzDecoder;
use md5::{Digest, Md5};
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

pub struct DbInfo {
    pub name: String,
    pub version: u32,
    pub date: String,
}

fn parse_header(h: &[u8]) -> Result<(DbInfo, String)> {
    let s = std::str::from_utf8(h).context("CVD header is not text")?.trim_end_matches([' ', '\0']);
    let f: Vec<&str> = s.split(':').collect();
    if f.len() < 6 || f[0] != "ClamAV-VDB" {
        bail!("not a CVD/CLD header");
    }
    Ok((DbInfo { name: String::new(), version: f[2].parse().unwrap_or(0), date: f[1].to_string() }, f[5].to_string()))
}

struct Md5Reader<R> {
    inner: R,
    hasher: Md5,
}

impl<R: Read> Read for Md5Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
        }
        Ok(n)
    }
}

/// Stream tar members without buffering huge members whole in RAM.
fn each_tar_member_stream(mut r: impl Read, f: &mut dyn FnMut(&str, &mut dyn BufRead) -> Result<()>) -> Result<()> {
    let mut hdr = [0u8; 512];
    loop {
        if r.read_exact(&mut hdr).is_err() {
            return Ok(());
        }
        if hdr.iter().all(|&b| b == 0) {
            return Ok(());
        }
        let name_end = hdr[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = String::from_utf8_lossy(&hdr[..name_end]).to_string();
        let size_str = String::from_utf8_lossy(&hdr[124..136]);
        let size = u64::from_str_radix(size_str.trim_matches(|c: char| c == '\0' || c == ' '), 8).unwrap_or(0);
        let is_file = hdr[156] == b'0' || hdr[156] == 0;
        {
            let mut limited = (&mut r).take(size);
            if is_file {
                let mut br = BufReader::with_capacity(64 << 10, &mut limited);
                f(&name, &mut br)?;
            }
            // Drain any unread bytes of this member
            std::io::copy(&mut limited, &mut std::io::sink())?;
        }
        let pad = ((512 - (size % 512)) % 512) as usize;
        if pad > 0 {
            let mut p = [0u8; 512];
            r.read_exact(&mut p[..pad])?;
        }
    }
}

/// Stream one container database file; calls `f(member_name, reader)` for every member.
pub fn read_container_stream(path: &Path, verify_md5: bool, f: &mut dyn FnMut(&str, &mut dyn BufRead) -> Result<()>) -> Result<DbInfo> {
    let mut file = File::open(path).with_context(|| format!("reading {}", path.display()))?;
    let mut hdr = [0u8; 512];
    file.read_exact(&mut hdr).with_context(|| format!("{} too short", path.display()))?;
    let (mut info, md5hex) = parse_header(&hdr)?;
    info.name = path.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    let check_md5 = verify_md5 && ext == "cvd" && !md5hex.is_empty();

    let mut peek = [0u8; 2];
    let n = file.read(&mut peek)?;
    let is_gz = n == 2 && peek[0] == 0x1f && peek[1] == 0x8b;

    let mut md5r = Md5Reader {
        inner: std::io::Cursor::new(&peek[..n]).chain(BufReader::with_capacity(128 << 10, file)),
        hasher: Md5::new(),
    };

    if is_gz {
        let mut gz = GzDecoder::new(&mut md5r);
        each_tar_member_stream(&mut gz, f)?;
        // Drain any remaining gzip trailer bytes so MD5 covers the whole payload
        let _ = std::io::copy(&mut gz, &mut std::io::sink());
    } else {
        each_tar_member_stream(&mut md5r, f)?;
    }
    // Drain any trailing bytes (tar end-of-archive blocks) so MD5 matches
    let _ = std::io::copy(&mut md5r, &mut std::io::sink());

    if check_md5 {
        let got = hex(&md5r.hasher.finalize());
        if got != md5hex {
            bail!("{}: MD5 mismatch (corrupt download?)", path.display());
        }
    }
    Ok(info)
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
