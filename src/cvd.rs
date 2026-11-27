//! Reading ClamAV signature databases: .cvd (gzip tar), .cld (tar or gzip tar)
//! and loose signature files in a directory.

use anyhow::{bail, Context, Result};
use flate2::read::GzDecoder;
use md5::{Digest, Md5};
use std::io::Read;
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

/// Iterate over the members of a tar stream, calling `f(name, data)` for each regular file.
fn each_tar_member(mut r: impl Read, f: &mut dyn FnMut(&str, &[u8]) -> Result<()>) -> Result<()> {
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
        let size = u64::from_str_radix(size_str.trim_matches(|c: char| c == '\0' || c == ' '), 8).unwrap_or(0) as usize;
        let mut data = vec![0u8; size];
        r.read_exact(&mut data)?;
        let pad = (512 - size % 512) % 512;
        if pad > 0 {
            let mut p = vec![0u8; pad];
            r.read_exact(&mut p)?;
        }
        if hdr[156] == b'0' || hdr[156] == 0 {
            f(&name, &data)?;
        }
    }
}

/// Load one container database file; calls `f(member_name, contents)` for every member.
pub fn read_container(path: &Path, f: &mut dyn FnMut(&str, &[u8]) -> Result<()>) -> Result<DbInfo> {
    let data = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    if data.len() < 512 {
        bail!("{} too short", path.display());
    }
    let (mut info, md5hex) = parse_header(&data[..512])?;
    info.name = path.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let body = &data[512..];
    let is_gz = body.len() > 2 && body[0] == 0x1f && body[1] == 0x8b;
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    if ext == "cvd" {
        // The header carries the MD5 of the compressed payload; reject damaged files.
        let got = hex(&Md5::digest(body));
        if !md5hex.is_empty() && got != md5hex {
            bail!("{}: MD5 mismatch (corrupt download?)", path.display());
        }
    }
    if is_gz {
        each_tar_member(GzDecoder::new(body), f)?;
    } else {
        each_tar_member(body, f)?;
    }
    Ok(info)
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
