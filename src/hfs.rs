//! HFS+ and HFSX volumes (Apple TN1150) in disk image partitions, read the way ClamAV reads
//! them (observed with `clamscan --debug` on real and modified volumes):
//! - a volume is recognised by `H+` version 4 or `HX` version 5 at offset 1024 (a partition only;
//!   ClamAV does not look for a volume in a file of its own);
//! - the catalog's leaf nodes are walked from the first leaf along the forward links; each file
//!   record of a regular file (BSD mode `S_IFREG`; links, devices and mode 0 are skipped) gives its
//!   data fork, then its resource fork, each read through the eight extents of the record;
//! - a file with a `com.apple.decmpfs` attribute (found in the first ten leaf nodes of the
//!   attributes tree) is compressed: type 3 (zlib, or stored after a 0x?F byte, in the attribute)
//!   gives the decompressed data, cut to the size in the header, in place of the data fork; type 4
//!   (zlib in the resource fork) ends the walk when the resource fork is smaller than the
//!   uncompressed size and gives nothing otherwise; other types (LZVN, LZFSE, uncompressed in the
//!   attribute) give nothing; the resource fork is scanned as it is;
//! - a fork that needs the extents overflow file, or lies outside the volume, and a leaf node with
//!   more records than fit in it end the walk;
//! - a fork whose logical size exceeds the file size limit or the scan size left ends the walk.

use std::collections::HashMap;
use std::io::Read;

const S_IFMT: u16 = 0o170000;
const S_IFREG: u16 = 0o100000;
/// Leaf nodes of the attributes tree searched for compression attributes.
const ATTR_NODES: usize = 10;
const DECMPFS: &[u8] = b"\0c\0o\0m\0.\0a\0p\0p\0l\0e\0.\0d\0e\0c\0m\0p\0f\0s";

fn be16(b: &[u8], o: usize) -> u16 {
    b.get(o..o + 2).map_or(0, |s| u16::from_be_bytes([s[0], s[1]]))
}

fn be32(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map_or(0, |s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn be64(b: &[u8], o: usize) -> u64 {
    b.get(o..o + 8).map_or(0, |s| u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

/// Whether a partition holds an HFS+ or HFSX volume.
pub fn is_hfsplus(part: &[u8]) -> bool {
    matches!(part.get(1024..1028), Some(b"H+\0\x04") | Some(b"HX\0\x05"))
}

/// `HFSPlusForkData`: logical size and the first eight extents (start block, block count).
struct Fork {
    size: u64,
    ext: [(u32, u32); 8],
}

impl Fork {
    fn at(b: &[u8], o: usize) -> Fork {
        let mut ext = [(0, 0); 8];
        for (i, e) in ext.iter_mut().enumerate() {
            *e = (be32(b, o + 16 + 8 * i), be32(b, o + 20 + 8 * i));
        }
        Fork { size: be64(b, o), ext }
    }
}

/// The walk cannot go on (a fork beyond its extents or outside the volume, a broken tree).
struct Broken;

struct Vol<'a> {
    d: &'a [u8],
    bs: u64,
}

impl<'a> Vol<'a> {
    /// `len` bytes at `off` in a fork, through its extents.
    fn read(&self, f: &Fork, off: u64, len: usize, out: &mut Vec<u8>) -> Result<(), Broken> {
        out.clear();
        let (mut pos, end) = (off, off.checked_add(len as u64).ok_or(Broken)?);
        let mut base = 0u64;
        for &(start, count) in &f.ext {
            let ext_len = u64::from(count) * self.bs;
            if pos < base + ext_len && pos < end {
                let take = (base + ext_len).min(end) - pos;
                let at = u64::from(start) * self.bs + (pos - base);
                let s = at.checked_add(take).filter(|&e| e <= self.d.len() as u64).ok_or(Broken)?;
                out.extend_from_slice(&self.d[at as usize..s as usize]);
                pos += take;
            }
            base += ext_len;
        }
        if pos < end { Err(Broken) } else { Ok(()) }
    }

    /// A whole fork: borrowed when its first extent holds it.
    fn fork<'b>(&'b self, f: &Fork, buf: &'b mut Vec<u8>) -> Result<&'b [u8], Broken> {
        let len = usize::try_from(f.size).map_err(|_| Broken)?;
        let (start, count) = f.ext[0];
        if f.size <= u64::from(count) * self.bs {
            let at = u64::from(start) * self.bs;
            let e = at.checked_add(f.size).filter(|&e| e <= self.d.len() as u64).ok_or(Broken)?;
            return Ok(&self.d[at as usize..e as usize]);
        }
        self.read(f, 0, len, buf)?;
        Ok(&buf[..])
    }
}

/// A B-tree file: node size, node count and first leaf from its header node.
struct Tree<'v, 'a> {
    vol: &'v Vol<'a>,
    fork: Fork,
    node_size: usize,
    nodes: u32,
    first_leaf: u32,
}

impl<'v, 'a> Tree<'v, 'a> {
    fn open(vol: &'v Vol<'a>, fork: Fork) -> Option<Tree<'v, 'a>> {
        let mut h = Vec::new();
        vol.read(&fork, 0, 14 + 106, &mut h).ok()?;
        let node_size = usize::from(be16(&h, 14 + 18));
        if !node_size.is_power_of_two() || !(512..=32768).contains(&node_size) {
            return None;
        }
        let nodes = u64::from(be32(&h, 14 + 22)).min(fork.size / node_size as u64).min((vol.d.len() / node_size) as u64) as u32;
        Some(Tree { vol, fork, node_size, nodes, first_leaf: be32(&h, 14 + 10) })
    }

    /// Leaf node `n` into `buf`: its forward link and its records.
    fn leaf<'b>(&self, n: u32, buf: &'b mut Vec<u8>) -> Result<(u32, Vec<&'b [u8]>), Broken> {
        if n >= self.nodes {
            return Err(Broken);
        }
        self.vol.read(&self.fork, u64::from(n) * self.node_size as u64, self.node_size, buf)?;
        let b = &buf[..];
        if b[8] as i8 != -1 {
            return Err(Broken);
        }
        let ns = self.node_size;
        let count = usize::from(be16(b, 10));
        if count > (ns - 14) / 2 {
            return Err(Broken);
        }
        let offs: Vec<usize> = (0..=count).map(|i| usize::from(be16(b, ns - 2 - 2 * i))).collect();
        let table = ns - 2 * (count + 1);
        let recs = offs.windows(2).filter(|w| w[0] >= 14 && w[0] < w[1] && w[1] <= table).map(|w| &b[w[0]..w[1]]).collect();
        Ok((be32(b, 0), recs))
    }
}

/// The `com.apple.decmpfs` attributes (inline data) in the first leaf nodes of the attributes tree.
fn decmpfs_attrs(vol: &Vol<'_>, vh: &[u8]) -> HashMap<u32, Vec<u8>> {
    let mut map = HashMap::new();
    let fork = Fork::at(vh, 352);
    if fork.size == 0 {
        return map;
    }
    let Some(tree) = Tree::open(vol, fork) else { return map };
    let (mut n, mut buf) = (tree.first_leaf, Vec::new());
    for _ in 0..ATTR_NODES {
        if n == 0 {
            break;
        }
        let Ok((next, recs)) = tree.leaf(n, &mut buf) else { break };
        for r in recs {
            let k = usize::from(be16(r, 0)) + 2;
            let name_len = usize::from(be16(r, 12)) * 2;
            if r.get(14..14 + name_len) != Some(DECMPFS) || be32(r, k) != 0x10 {
                continue;
            }
            let size = be32(r, k + 12) as usize;
            if let Some(v) = r.get(k + 16..k + 16 + size) {
                map.entry(be32(r, 4)).or_insert_with(|| v.to_vec());
            }
        }
        n = next;
    }
    map
}

/// What a compressed file gives: `Ok(Some)` data to scan, `Ok(None)` nothing, `Err` the walk ends.
fn decompressed(attr: &[u8], rsrc_size: u64, max_one: usize) -> Result<Option<Vec<u8>>, Broken> {
    let (kind, size) = (be32(attr, 4).swap_bytes(), u64::from_le_bytes(attr.get(8..16).and_then(|s| s.try_into().ok()).unwrap_or([0; 8])));
    match kind {
        3 => {
            let size = usize::try_from(size).unwrap_or(usize::MAX);
            if size > max_one {
                return Ok(None);
            }
            let payload = &attr[16..];
            let mut out = Vec::new();
            match payload.first() {
                None => {}
                Some(b) if b & 0x0f == 0x0f => out.extend_from_slice(&payload[1..payload.len().min(size + 1)]),
                Some(_) => {
                    let _ = flate2::read::ZlibDecoder::new(payload).take(size as u64).read_to_end(&mut out);
                }
            }
            Ok((!out.is_empty()).then_some(out))
        }
        4 if rsrc_size < size => Err(Broken),
        _ => Ok(None),
    }
}

/// Walk a volume's files (see the module documentation): `visit(name, bytes, size)` for each
/// fork or decompressed file, false to stop.
pub(crate) fn visit_hfsplus(part: &[u8], max_one: usize, max_total: usize, max_files: usize, visit: &mut dyn FnMut(&str, &[u8], u64) -> bool) {
    if !is_hfsplus(part) {
        return;
    }
    let vh = &part[1024..];
    let bs = u64::from(be32(vh, 40));
    if !bs.is_power_of_two() || !(512..=1 << 24).contains(&bs) {
        return;
    }
    let vol = Vol { d: part, bs };
    let Some(cat) = Tree::open(&vol, Fork::at(vh, 272)) else { return };
    let attrs = decmpfs_attrs(&vol, vh);
    let (mut total, mut files) = (0usize, 0usize);
    let mut seen = vec![false; cat.nodes as usize];
    let (mut n, mut node, mut fbuf) = (cat.first_leaf, Vec::new(), Vec::new());
    while n != 0 && (n as usize) < seen.len() && !seen[n as usize] {
        seen[n as usize] = true;
        let Ok((next, recs)) = cat.leaf(n, &mut node) else { return };
        for r in recs {
            let k = usize::from(be16(r, 0)) + 2;
            let Some(rec) = r.get(k..k + 248) else { continue };
            if be16(rec, 0) != 2 || be16(rec, 42) & S_IFMT != S_IFREG {
                continue;
            }
            let name_len = usize::from(be16(r, 6)).min(255);
            let name: String = char::decode_utf16((0..name_len).map(|i| be16(r, 8 + 2 * i))).map(|c| c.unwrap_or('\u{FFFD}')).collect();
            let (data, rsrc) = (Fork::at(rec, 88), Fork::at(rec, 168));
            let compressed = attrs.get(&be32(rec, 8)).filter(|a| a.len() >= 16 && a.starts_with(b"fpmc"));
            if let Some(attr) = compressed {
                let Ok(out) = decompressed(attr, rsrc.size, max_one) else { return };
                if let Some(v) = out {
                    if total + v.len() > max_total || files >= max_files {
                        return;
                    }
                    total += v.len();
                    files += 1;
                    if !visit(&name, &v, attr.len() as u64) {
                        return;
                    }
                }
            }
            for f in [&data, &rsrc].into_iter().skip(usize::from(compressed.is_some())) {
                if f.size == 0 {
                    continue;
                }
                if f.size > max_one as u64 || (total as u64).saturating_add(f.size) > max_total as u64 || files >= max_files {
                    return;
                }
                let Ok(bytes) = vol.fork(f, &mut fbuf) else { return };
                total += bytes.len();
                files += 1;
                if !visit(&name, bytes, f.size) {
                    return;
                }
            }
        }
        n = next;
    }
}

/// The files of a volume, for standalone use and fuzzing.
pub fn extract_hfsplus(part: &[u8], max_one: usize, max_total: usize, max_files: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    visit_hfsplus(part, max_one, max_total, max_files, &mut |_, b, _| {
        out.push(b.to_vec());
        true
    });
    out
}
