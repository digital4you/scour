//! PE header signals (Microsoft PE/COFF specification: COFF file header, optional header data
//! directories, section table). Only the headers are read, plus the raw data of the entry-point
//! section when the import table is tiny (for its entropy). Each signal is weak on its own and
//! the family adds at most `PE_CAP` to the score: packed installers and games are common.

use super::{Collector, Sig};

const MAX_SECTIONS: usize = 96;
/// Entry-point section bytes read for the entropy.
const MAX_ENTROPY_BYTES: usize = 1 << 20;
const PACKED_ENTROPY: f32 = 7.2;
/// Import directory at most this large counts as tiny (one descriptor and the terminator).
const TINY_IMPORTS: u32 = 40;
const VIRTUAL_CODE: u32 = 64 << 10;

const SCN_CODE: u32 = 0x0000_0020;
const SCN_EXECUTE: u32 = 0x2000_0000;
const SCN_WRITE: u32 = 0x8000_0000;

/// Section names of packers and protectors (lower case, as stored without NUL padding).
const PACKER_SECTIONS: &[&str] = &[
    "upx0", "upx1", "upx2", ".aspack", ".adata", ".mpress1", ".mpress2", ".petite", ".nsp0", ".nsp1", ".nsp2", ".vmp0", ".vmp1",
    ".vmp2", ".themida", ".winlice", ".enigma1", ".enigma2", "pec2to", "pec2mo", "pec2", "pecompact", ".perplex", ".yp",
    "kkrunchy", ".packed", ".rlpack", "mew", "pebundle", ".mackt", ".spack", ".svkp",
];

struct Section {
    name: String,
    vsize: u32,
    va: u32,
    raw_size: u32,
    raw_ptr: u32,
    chars: u32,
}

fn rd16(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o.checked_add(2)?).map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn rd32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o.checked_add(4)?).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Entry point RVA, import directory (RVA, size) and sections.
fn parse(b: &[u8]) -> Option<(u32, (u32, u32), Vec<Section>)> {
    let pe = rd32(b, 0x3c)? as usize;
    if b.get(pe..pe.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let nsec = (rd16(b, pe + 6)? as usize).min(MAX_SECTIONS);
    let opt_size = rd16(b, pe + 20)? as usize;
    let opt = pe + 24;
    let magic = rd16(b, opt)?;
    let ep = rd32(b, opt + 16)?;
    let (nrva_off, dd) = if magic == 0x20b { (opt + 108, opt + 112) } else { (opt + 92, opt + 96) };
    let imports = if rd32(b, nrva_off).unwrap_or(0) > 1 && dd + 16 <= opt + opt_size {
        (rd32(b, dd + 8).unwrap_or(0), rd32(b, dd + 12).unwrap_or(0))
    } else {
        (0, 0)
    };
    let table = opt + opt_size;
    let mut sections = Vec::with_capacity(nsec);
    for i in 0..nsec {
        let s = table + i * 40;
        let Some(raw) = b.get(s..s + 40) else { break };
        let name_end = raw[..8].iter().position(|&c| c == 0).unwrap_or(8);
        sections.push(Section {
            name: String::from_utf8_lossy(&raw[..name_end]).into_owned(),
            vsize: rd32(raw, 8)?,
            va: rd32(raw, 12)?,
            raw_size: rd32(raw, 16)?,
            raw_ptr: rd32(raw, 20)?,
            chars: rd32(raw, 36)?,
        });
    }
    Some((ep, imports, sections))
}

pub(super) fn inspect(c: &mut Collector, data: &[u8], d: usize) {
    let Some((ep, (imp_rva, imp_size), sections)) = parse(data) else { return };
    let shown = |s: &Section| super::clip(&s.name, 8);
    if let Some(s) = sections.iter().find(|s| PACKER_SECTIONS.iter().any(|p| s.name.eq_ignore_ascii_case(p))) {
        c.add_at(Sig::PePacker, &shown(s), d);
    }
    if let Some(s) = sections.iter().find(|s| s.chars & (SCN_EXECUTE | SCN_WRITE) == SCN_EXECUTE | SCN_WRITE) {
        c.add_at(Sig::PeWx, &format!("{} (characteristics 0x{:08x})", shown(s), s.chars), d);
    }
    if let Some(s) = sections.iter().find(|s| s.raw_size == 0 && s.vsize >= VIRTUAL_CODE && s.chars & (SCN_EXECUTE | SCN_CODE) != 0) {
        c.add_at(Sig::PeVirtualCode, &format!("{} ({} KiB in memory, none in the file)", shown(s), s.vsize >> 10), d);
    }
    if ep == 0 || sections.is_empty() {
        return;
    }
    let holds = |s: &Section| {
        let span = if s.vsize == 0 { s.raw_size } else { s.vsize.max(s.raw_size) };
        ep >= s.va && (ep - s.va) < span
    };
    let Some(idx) = sections.iter().position(holds) else {
        c.add_at(Sig::PeEpOutside, &format!("entry point RVA 0x{ep:x}, {} sections", sections.len()), d);
        return;
    };
    let s = &sections[idx];
    if sections.len() >= 2 && idx == sections.len() - 1 {
        c.add_at(Sig::PeEpLast, &format!("entry point in {} (section {} of {})", shown(s), idx + 1, sections.len()), d);
    }
    if imp_rva == 0 || imp_size <= TINY_IMPORTS {
        let start = s.raw_ptr as usize;
        let end = start.saturating_add((s.raw_size as usize).min(MAX_ENTROPY_BYTES)).min(data.len());
        if end > start && end - start >= 1024 {
            let e = crate::containers::shannon_entropy(&data[start..end]);
            if e >= PACKED_ENTROPY {
                c.add_at(Sig::PePackedEntry, &format!("entropy {e:.2} in {}, import directory {imp_size} bytes", shown(s)), d);
            }
        }
    }
}
