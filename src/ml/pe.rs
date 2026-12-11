//! Full pure-Rust PE EMBER-v3 (`thrember`) feature extractor (`0..2568`) and PE subtype
//! classifier (`Win32` / `Win64` / `DotNet`).
//!
//! Zero external PE crates: bounds-checked, fuzz-safe binary parsing matching `pefile` +
//! `thrember_features.py` across all 12 feature groups.

use super::authenticode::extract_authenticode;
use super::features::{extract_generic_into, feature_hasher_add, shannon_entropy_bytes, FULL_PE_DIM};
use super::gbdt::ModelKind;
use std::collections::HashSet;

const MAX_SECTIONS: usize = 96;
const MAX_IMPORT_DESCRIPTORS: usize = 2048;
const MAX_IMPORTS_PER_DLL: usize = 16384;
const MAX_EXPORTS: usize = 32768;

/// `pefile.section_characteristics` exact `(mask, suffix)` pairs (`sc[10:]`).
const SECTION_CHARS: &[(u32, &str)] = &[
    (0x0000_0001, "TYPE_DSECT"),
    (0x0000_0002, "TYPE_NOLOAD"),
    (0x0000_0004, "TYPE_GROUP"),
    (0x0000_0008, "TYPE_NO_PAD"),
    (0x0000_0010, "TYPE_COPY"),
    (0x0000_0020, "CNT_CODE"),
    (0x0000_0040, "CNT_INITIALIZED_DATA"),
    (0x0000_0080, "CNT_UNINITIALIZED_DATA"),
    (0x0000_0100, "LNK_OTHER"),
    (0x0000_0200, "LNK_INFO"),
    (0x0000_0400, "LNK_OVER"),
    (0x0000_0800, "LNK_REMOVE"),
    (0x0000_1000, "LNK_COMDAT"),
    (0x0000_4000, "MEM_PROTECTED"),
    (0x0000_4000, "NO_DEFER_SPEC_EXC"),
    (0x0000_8000, "GPREL"),
    (0x0000_8000, "MEM_FARDATA"),
    (0x0001_0000, "MEM_SYSHEAP"),
    (0x0002_0000, "MEM_PURGEABLE"),
    (0x0002_0000, "MEM_16BIT"),
    (0x0004_0000, "MEM_LOCKED"),
    (0x0008_0000, "MEM_PRELOAD"),
    (0x0010_0000, "ALIGN_1BYTES"),
    (0x0020_0000, "ALIGN_2BYTES"),
    (0x0030_0000, "ALIGN_4BYTES"),
    (0x0040_0000, "ALIGN_8BYTES"),
    (0x0050_0000, "ALIGN_16BYTES"),
    (0x0060_0000, "ALIGN_32BYTES"),
    (0x0070_0000, "ALIGN_64BYTES"),
    (0x0080_0000, "ALIGN_128BYTES"),
    (0x0090_0000, "ALIGN_256BYTES"),
    (0x00a0_0000, "ALIGN_512BYTES"),
    (0x00b0_0000, "ALIGN_1024BYTES"),
    (0x00c0_0000, "ALIGN_2048BYTES"),
    (0x00d0_0000, "ALIGN_4096BYTES"),
    (0x00e0_0000, "ALIGN_8192BYTES"),
    (0x00f0_0000, "ALIGN_MASK"),
    (0x0100_0000, "LNK_NRELOC_OVFL"),
    (0x0200_0000, "MEM_DISCARDABLE"),
    (0x0400_0000, "MEM_NOT_CACHED"),
    (0x0800_0000, "MEM_NOT_PAGED"),
    (0x1000_0000, "MEM_SHARED"),
    (0x2000_0000, "MEM_EXECUTE"),
    (0x4000_0000, "MEM_READ"),
    (0x8000_0000, "MEM_WRITE"),
];

const DLL_CHAR_MASKS: [u16; 11] = [
    0x0020, // HIGH_ENTROPY_VA
    0x0040, // DYNAMIC_BASE
    0x0080, // FORCE_INTEGRITY
    0x0100, // NX_COMPAT
    0x0200, // NO_ISOLATION
    0x0400, // NO_SEH
    0x0800, // NO_BIND
    0x1000, // APPCONTAINER
    0x2000, // WDM_DRIVER
    0x4000, // GUARD_CF
    0x8000, // TERMINAL_SERVER_AWARE
];

#[inline]
fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o.checked_add(2)?)?.try_into().ok()?))
}

#[inline]
fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o.checked_add(4)?)?.try_into().ok()?))
}

#[inline]
fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o.checked_add(8)?)?.try_into().ok()?))
}

fn machine_type_index(m: u16) -> u32 {
    match m {
        0x0000 => 0,
        0x014c => 1,  // I386
        0x0162 => 2,  // R3000
        0x0166 => 3,  // R4000
        0x0168 => 4,  // R10000
        0x0169 => 5,  // WCEMIPSV2
        0x0184 => 6,  // ALPHA
        0x01a2 => 7,  // SH3
        0x01a3 => 8,  // SH3DSP
        0x01a4 => 9,  // SH3E
        0x01a6 => 10, // SH4
        0x01a8 => 11, // SH5
        0x01c0 => 12, // ARM
        0x01c2 => 13, // THUMB
        0x01c4 => 14, // ARMNT
        0x01d3 => 15, // AM33
        0x01f0 => 16, // POWERPC
        0x01f1 => 17, // POWERPCFP
        0x0200 => 18, // IA64
        0x0266 => 19, // MIPS16
        0x0284 => 21, // AXP64 (20 is ALPHA64, same code 0x0284 -> pefile maps 0x0284 to AXP64)
        0x0366 => 22, // MIPSFPU
        0x0466 => 23, // MIPSFPU16
        0x0520 => 24, // TRICORE
        0x0cef => 25, // CEF
        0x0ebc => 26, // EBC
        0x5032 => 27, // RISCV32
        0x5064 => 28, // RISCV64
        0x5128 => 29, // RISCV128
        0x6232 => 30, // LOONGARCH32
        0x6264 => 31, // LOONGARCH64
        0x8664 => 32, // AMD64
        0x9041 => 33, // M32R
        0xaa64 => 34, // ARM64
        0xc0ee => 35, // CEE
        _ => 0,
    }
}

fn subsystem_type_index(s: u16) -> u32 {
    match s {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 3,
        5 => 4,
        7 => 5,
        8 => 6,
        9 => 7,
        10 => 8,
        11 => 9,
        12 => 10,
        13 => 11,
        14 => 12,
        16 => 13,
        _ => 0,
    }
}

struct ParsedSection {
    name: String,
    vsize: u32,
    va: u32,
    raw_size: u32,
    raw_ptr: u32,
    chars: u32,
}

struct ParsedPe {
    pe_off: usize,
    pe64: bool,
    timestamp: u32,
    machine: u16,
    num_sections_hdr: u16,
    num_symbols: u32,
    opt_size: u16,
    ptr_symtab: u32,
    coff_chars: u16,
    // Optional header
    subsystem: u16,
    major_image_ver: u16,
    minor_image_ver: u16,
    major_linker_ver: u8,
    minor_linker_ver: u8,
    major_os_ver: u16,
    minor_os_ver: u16,
    major_subsys_ver: u16,
    minor_subsys_ver: u16,
    sizeof_code: u32,
    sizeof_headers: u32,
    sizeof_image: u32,
    sizeof_init_data: u32,
    sizeof_uninit_data: u32,
    stack_reserve: u64,
    stack_commit: u64,
    heap_reserve: u64,
    heap_commit: u64,
    entry_point: u32,
    base_of_code: u32,
    image_base: u64,
    section_alignment: u32,
    file_alignment: u32,
    checksum: u32,
    num_rva_and_sizes: u32,
    dll_chars: u16,
    data_dirs: [(u32, u32); 16], // (va, size)
    sections: Vec<ParsedSection>,
}

impl ParsedPe {
    fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < 0x40 || &data[..2] != b"MZ" {
            return None;
        }
        let pe_off = u32_at(data, 0x3c)? as usize;
        if data.get(pe_off..pe_off.checked_add(24)?)? != b"PE\0\0" && data.get(pe_off..pe_off + 4)? != b"PE\0\0" {
            return None;
        }
        let coff = pe_off + 4;
        let machine = u16_at(data, coff)?;
        let num_sections_hdr = u16_at(data, coff + 2)?;
        let timestamp = u32_at(data, coff + 4)?;
        let ptr_symtab = u32_at(data, coff + 8)?;
        let num_symbols = u32_at(data, coff + 12)?;
        let opt_size = u16_at(data, coff + 16)?;
        let coff_chars = u16_at(data, coff + 18)?;

        let opt = pe_off + 24;
        let magic = u16_at(data, opt)?;
        if magic != 0x010b && magic != 0x020b {
            return None;
        }
        let pe64 = magic == 0x020b;

        let major_linker_ver = *data.get(opt + 2)?;
        let minor_linker_ver = *data.get(opt + 3)?;
        let sizeof_code = u32_at(data, opt + 4)?;
        let sizeof_init_data = u32_at(data, opt + 8)?;
        let sizeof_uninit_data = u32_at(data, opt + 12)?;
        let entry_point = u32_at(data, opt + 16)?;
        let base_of_code = u32_at(data, opt + 20)?;

        let (
            image_base,
            section_alignment,
            file_alignment,
            major_os_ver,
            minor_os_ver,
            major_image_ver,
            minor_image_ver,
            major_subsys_ver,
            minor_subsys_ver,
            sizeof_image,
            sizeof_headers,
            checksum,
            subsystem,
            dll_chars,
            stack_reserve,
            stack_commit,
            heap_reserve,
            heap_commit,
            num_rva_and_sizes,
            dd_off,
        ) = if pe64 {
            (
                u64_at(data, opt + 24)?,
                u32_at(data, opt + 32)?,
                u32_at(data, opt + 36)?,
                u16_at(data, opt + 40)?,
                u16_at(data, opt + 42)?,
                u16_at(data, opt + 44)?,
                u16_at(data, opt + 46)?,
                u16_at(data, opt + 48)?,
                u16_at(data, opt + 50)?,
                u32_at(data, opt + 56)?,
                u32_at(data, opt + 60)?,
                u32_at(data, opt + 64)?,
                u16_at(data, opt + 68)?,
                u16_at(data, opt + 70)?,
                u64_at(data, opt + 72)?,
                u64_at(data, opt + 80)?,
                u64_at(data, opt + 88)?,
                u64_at(data, opt + 96)?,
                u32_at(data, opt + 108)?,
                opt + 112,
            )
        } else {
            (
                u32_at(data, opt + 28)? as u64,
                u32_at(data, opt + 32)?,
                u32_at(data, opt + 36)?,
                u16_at(data, opt + 40)?,
                u16_at(data, opt + 42)?,
                u16_at(data, opt + 44)?,
                u16_at(data, opt + 46)?,
                u16_at(data, opt + 48)?,
                u16_at(data, opt + 50)?,
                u32_at(data, opt + 56)?,
                u32_at(data, opt + 60)?,
                u32_at(data, opt + 64)?,
                u16_at(data, opt + 68)?,
                u16_at(data, opt + 70)?,
                u32_at(data, opt + 72)? as u64,
                u32_at(data, opt + 76)? as u64,
                u32_at(data, opt + 80)? as u64,
                u32_at(data, opt + 84)? as u64,
                u32_at(data, opt + 92)?,
                opt + 96,
            )
        };

        let mut data_dirs = [(0u32, 0u32); 16];
        let n_dd = (num_rva_and_sizes as usize).min(16);
        let opt_end = opt.saturating_add(opt_size as usize).min(data.len());
        for i in 0..n_dd {
            let o = dd_off + i * 8;
            if o + 8 <= opt_end {
                data_dirs[i] = (u32_at(data, o).unwrap_or(0), u32_at(data, o + 4).unwrap_or(0));
            }
        }

        let sec_table = opt.checked_add(opt_size as usize)?;
        let nsec = (num_sections_hdr as usize).min(MAX_SECTIONS);
        let mut sections = Vec::with_capacity(nsec);
        for i in 0..nsec {
            let s = sec_table.checked_add(i * 40)?;
            let Some(raw) = data.get(s..s + 40) else { break };
            // pefile strips leading/trailing NULs (`section.Name.strip(b"\x00").decode(errors="ignore").lower()`)
            let trimmed = strip_nuls(&raw[..8]);
            let name = String::from_utf8_lossy(trimmed).to_ascii_lowercase();
            sections.push(ParsedSection {
                name,
                vsize: u32_at(raw, 8).unwrap_or(0),
                va: u32_at(raw, 12).unwrap_or(0),
                raw_size: u32_at(raw, 16).unwrap_or(0),
                raw_ptr: u32_at(raw, 20).unwrap_or(0),
                chars: u32_at(raw, 36).unwrap_or(0),
            });
        }

        Some(ParsedPe {
            pe_off,
            pe64,
            timestamp,
            machine,
            num_sections_hdr,
            num_symbols,
            opt_size,
            ptr_symtab,
            coff_chars,
            subsystem,
            major_image_ver,
            minor_image_ver,
            major_linker_ver,
            minor_linker_ver,
            major_os_ver,
            minor_os_ver,
            major_subsys_ver,
            minor_subsys_ver,
            sizeof_code,
            sizeof_headers,
            sizeof_image,
            sizeof_init_data,
            sizeof_uninit_data,
            stack_reserve,
            stack_commit,
            heap_reserve,
            heap_commit,
            entry_point,
            base_of_code,
            image_base,
            section_alignment,
            file_alignment,
            checksum,
            num_rva_and_sizes,
            dll_chars,
            data_dirs,
            sections,
        })
    }

    /// Classify PE binary into EMBER2024 specialist kind (`DotNet`, `Win64`, `Win32`).
    pub fn specialist_kind(&self) -> ModelKind {
        // DataDirectory[14] = IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR (CLR Runtime Header)
        if self.data_dirs[14].0 != 0 && self.data_dirs[14].1 != 0 {
            ModelKind::DotNet
        } else if self.pe64 {
            ModelKind::Win64
        } else {
            ModelKind::Win32
        }
    }

    /// Translate RVA to file offset (matching `pefile`'s `get_offset_from_rva`).
    fn rva_to_off(&self, rva: u32, file_len: usize) -> Option<usize> {
        let rva64 = rva as u64;
        for s in &self.sections {
            let va = s.va as u64;
            let span = (s.vsize.max(s.raw_size)) as u64;
            if span > 0 && rva64 >= va && rva64 < va + span {
                let delta = rva64 - va;
                let adj_ptr = if self.file_alignment >= 0x200 {
                    (s.raw_ptr as u64) & !0x1ff
                } else {
                    s.raw_ptr as u64
                };
                let off = adj_ptr.checked_add(delta)? as usize;
                if off < file_len {
                    return Some(off);
                }
            }
        }
        if (rva as usize) < (self.sizeof_headers as usize).min(file_len) {
            return Some(rva as usize);
        }
        None
    }
}

fn strip_nuls(mut b: &[u8]) -> &[u8] {
    while let Some((&0, rest)) = b.split_first() {
        b = rest;
    }
    while let Some((&0, rest)) = b.split_last() {
        b = rest;
    }
    b
}

fn read_cstr<'a>(data: &'a [u8], off: usize, max_len: usize) -> Option<&'a str> {
    if off >= data.len() {
        return None;
    }
    let slice = &data[off..data.len().min(off.saturating_add(max_len))];
    let end = memchr::memchr(0, slice).unwrap_or(slice.len());
    if end == 0 {
        return None;
    }
    std::str::from_utf8(&slice[..end]).ok()
}

/// Inspect PE header cheaply to determine its EMBER specialist (`Win32`, `Win64`, `DotNet`).
pub fn classify_pe(data: &[u8]) -> Option<ModelKind> {
    if data.len() < 0x40 || &data[..2] != b"MZ" {
        return None;
    }
    let pe_off = u32_at(data, 0x3c)? as usize;
    if data.get(pe_off..pe_off.checked_add(26)?)?.get(..4) != Some(b"PE\0\0") {
        return None;
    }
    let opt_size = u16_at(data, pe_off + 20)? as usize;
    let opt = pe_off + 24;
    let magic = u16_at(data, opt)?;
    let (pe64, dd_off, nrva_off) = match magic {
        0x010b => (false, opt + 96, opt + 92),
        0x020b => (true, opt + 112, opt + 108),
        _ => return None,
    };
    let nrva = u32_at(data, nrva_off).unwrap_or(0);
    if nrva > 14 {
        let clr_off = dd_off + 14 * 8;
        if clr_off + 8 <= opt + opt_size {
            let clr_va = u32_at(data, clr_off).unwrap_or(0);
            let clr_sz = u32_at(data, clr_off + 4).unwrap_or(0);
            if clr_va != 0 && clr_sz != 0 {
                return Some(ModelKind::DotNet);
            }
        }
    }
    Some(if pe64 { ModelKind::Win64 } else { ModelKind::Win32 })
}

/// Extract full 2,568-dimensional EMBER-v3 PE feature vector.
/// Returns `(features, detected_pe_specialist_kind)`.
pub fn extract_pe_features(data: &[u8]) -> (Vec<f32>, Option<ModelKind>) {
    let mut out = vec![0.0f32; FULL_PE_DIM];
    let parsed = ParsedPe::parse(data);
    extract_generic_into(data, parsed.is_some(), &mut out[..696]);

    let Some(pe) = parsed else {
        return (out, None);
    };

    // 1. HeaderFileInfo: 696..770 (74)
    extract_header(data, &pe, &mut out[696..770]);

    // 2. SectionInfo: 770..994 (224)
    extract_sections(data, &pe, &mut out[770..994]);

    // 3. ImportsInfo: 994..2276 (1282)
    extract_imports(data, &pe, &mut out[994..2276]);

    // 4. ExportsInfo: 2276..2405 (129)
    extract_exports(data, &pe, &mut out[2276..2405]);

    // 5. DataDirectories: 2405..2439 (34)
    extract_data_dirs(data, &pe, &mut out[2405..2439]);

    // 6. RichHeader: 2439..2472 (33)
    extract_rich_header(data, &pe, &mut out[2439..2472]);

    // 7. AuthenticodeSignature: 2472..2480 (8)
    let (sec_off, sec_sz) = pe.data_dirs[4];
    extract_authenticode(data, sec_off, sec_sz, pe.timestamp, &mut out[2472..2480]);

    // 8. PEFormatWarnings: 2480..2568 (88) — populate key structural warnings
    extract_pe_warnings(data, &pe, &mut out[2480..2568]);

    let kind = pe.specialist_kind();
    (out, Some(kind))
}

fn extract_header(data: &[u8], pe: &ParsedPe, out: &mut [f32]) {
    debug_assert_eq!(out.len(), 74);
    out[0] = pe.timestamp as f32;
    out[1] = pe.num_sections_hdr as f32;
    out[2] = pe.num_symbols as f32;
    out[3] = pe.opt_size as f32;
    out[4] = pe.ptr_symtab as f32;
    out[5] = machine_type_index(pe.machine) as f32;
    out[6] = subsystem_type_index(pe.subsystem) as f32;
    out[7] = pe.major_image_ver as f32;
    out[8] = pe.minor_image_ver as f32;
    out[9] = pe.major_linker_ver as f32;
    out[10] = pe.minor_linker_ver as f32;
    out[11] = pe.major_os_ver as f32;
    out[12] = pe.minor_os_ver as f32;
    out[13] = pe.major_subsys_ver as f32;
    out[14] = pe.minor_subsys_ver as f32;
    out[15] = pe.sizeof_code as f32;
    out[16] = pe.sizeof_headers as f32;
    out[17] = pe.sizeof_image as f32;
    out[18] = pe.sizeof_init_data as f32;
    out[19] = pe.sizeof_uninit_data as f32;
    out[20] = pe.stack_reserve as f32;
    out[21] = pe.stack_commit as f32;
    out[22] = pe.heap_reserve as f32;
    out[23] = pe.heap_commit as f32;
    out[24] = pe.entry_point as f32;
    out[25] = pe.base_of_code as f32;
    out[26] = pe.image_base as f32;
    out[27] = pe.section_alignment as f32;
    out[28] = pe.checksum as f32;
    out[29] = pe.num_rva_and_sizes as f32;

    // 16 COFF IMAGE_FILE_* characteristics (bits 0..16)
    for b in 0..16 {
        out[30 + b] = if (pe.coff_chars & (1u16 << b)) != 0 { 1.0 } else { 0.0 };
    }
    // 11 DLL characteristics
    for (i, &mask) in DLL_CHAR_MASKS.iter().enumerate() {
        out[46 + i] = if (pe.dll_chars & mask) != 0 { 1.0 } else { 0.0 };
    }
    // 17 DOS header fields (offsets in IMAGE_DOS_HEADER)
    // e_magic(0), e_cblp(2), e_cp(4), e_crlc(6), e_cparhdr(8), e_minalloc(10), e_maxalloc(12),
    // e_ss(14), e_sp(16), e_csum(18), e_ip(20), e_cs(22), e_lfarlc(24), e_ovno(26),
    // e_oemid(36), e_oeminfo(38), e_lfanew(60, u32)
    const DOS_U16_OFFS: [usize; 16] = [0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 36, 38];
    for (i, &off) in DOS_U16_OFFS.iter().enumerate() {
        out[57 + i] = u16_at(data, off).unwrap_or(0) as f32;
    }
    out[73] = u32_at(data, 60).unwrap_or(0) as f32;
}

fn extract_sections(data: &[u8], pe: &ParsedPe, out: &mut [f32]) {
    debug_assert_eq!(out.len(), 224);
    let file_len = data.len().max(1) as f64;

    // Entry section (matches thrember: last section containing aoep, else first MEM_EXECUTE section)
    let mut entry_section = String::new();
    for s in &pe.sections {
        let span = s.vsize.max(s.raw_size);
        if pe.entry_point >= s.va && pe.entry_point.saturating_sub(s.va) < span {
            entry_section = s.name.clone();
        }
    }
    if entry_section.is_empty() {
        for s in &pe.sections {
            if (s.chars & 0x2000_0000) != 0 {
                entry_section = s.name.clone();
                break;
            }
        }
    }

    // Overlay calculation (end of last raw section data)
    let mut max_raw_end = pe.sizeof_headers as usize;
    for s in &pe.sections {
        if s.raw_size > 0 {
            let adj_ptr = if pe.file_alignment >= 0x200 {
                (s.raw_ptr as usize) & !0x1ff
            } else {
                s.raw_ptr as usize
            };
            let end = adj_ptr.saturating_add(s.raw_size as usize);
            if end > max_raw_end {
                max_raw_end = end;
            }
        }
    }
    let (ov_size, ov_ratio, ov_ent) = if max_raw_end < data.len() {
        let ov = &data[max_raw_end..];
        (ov.len() as f64, (ov.len() as f64) / file_len, shannon_entropy_bytes(ov) as f64)
    } else {
        (0.0, 0.0, 0.0)
    };

    let mut n_zero_size = 0usize;
    let mut n_empty_name = 0usize;
    let mut n_rx = 0usize;
    let mut n_w = 0usize;

    let mut max_ent = ov_ent.max(0.0);
    let mut min_ent = ov_ent.min(0.0);
    let mut max_sratio = ov_ratio.max(0.0);
    let mut min_sratio = ov_ratio.min(0.0);
    let mut max_vratio = 0.0f64;
    let mut min_vratio = 0.0f64;

    let mut prop_buf = String::with_capacity(48);

    for s in &pe.sections {
        if s.raw_size == 0 {
            n_zero_size += 1;
        }
        if s.name.is_empty() {
            n_empty_name += 1;
        }
        if (s.chars & 0x6000_0000) == 0x6000_0000 {
            n_rx += 1;
        }
        if (s.chars & 0x8000_0000) != 0 {
            n_w += 1;
        }

        let ent = if s.raw_size > 0 && (s.raw_ptr as usize) < data.len() {
            let start = if pe.file_alignment >= 0x200 {
                (s.raw_ptr as usize) & !0x1ff
            } else {
                s.raw_ptr as usize
            };
            let end = start.saturating_add(s.raw_size as usize).min(data.len());
            if end > start {
                shannon_entropy_bytes(&data[start..end]) as f64
            } else {
                0.0
            }
        } else {
            0.0
        };
        let sratio = (s.raw_size as f64) / file_len;
        let vratio = (s.raw_size as f64) / (s.vsize.max(1) as f64);

        if ent > max_ent { max_ent = ent; }
        if ent < min_ent { min_ent = ent; }
        if sratio > max_sratio { max_sratio = sratio; }
        if sratio < min_sratio { min_sratio = sratio; }
        if vratio > max_vratio { max_vratio = vratio; }
        if vratio < min_vratio { min_vratio = vratio; }

        let nb = s.name.as_bytes();
        feature_hasher_add(&mut out[11..61], nb, s.raw_size as f64, true);
        feature_hasher_add(&mut out[61..111], nb, s.vsize as f64, true);
        feature_hasher_add(&mut out[111..161], nb, ent, true);

        for &(mask, pname) in SECTION_CHARS {
            if (s.chars & mask) != 0 {
                prop_buf.clear();
                prop_buf.push_str(&s.name);
                prop_buf.push(':');
                prop_buf.push_str(pname);
                feature_hasher_add(&mut out[161..211], prop_buf.as_bytes(), 1.0, true);
            }
        }
    }

    out[0] = pe.sections.len() as f32;
    out[1] = n_zero_size as f32;
    out[2] = n_empty_name as f32;
    out[3] = n_rx as f32;
    out[4] = n_w as f32;
    out[5] = max_ent as f32;
    out[6] = min_ent as f32;
    out[7] = max_sratio as f32;
    out[8] = min_sratio as f32;
    out[9] = max_vratio as f32;
    out[10] = min_vratio as f32;

    feature_hasher_add(&mut out[211..221], entry_section.as_bytes(), 1.0, true);

    out[221] = ov_size as f32;
    out[222] = ov_ratio as f32;
    out[223] = ov_ent as f32;
}

fn extract_imports(data: &[u8], pe: &ParsedPe, out: &mut [f32]) {
    debug_assert_eq!(out.len(), 1282);
    let (imp_rva, imp_size) = pe.data_dirs[1];
    if imp_rva == 0 || imp_size == 0 {
        return;
    }
    let Some(base_off) = pe.rva_to_off(imp_rva, data.len()) else {
        return;
    };

    let mut unique_libs: HashSet<String> = HashSet::new();
    let mut total_imports = 0usize;
    let mut key_buf = String::with_capacity(96);

    for i in 0..MAX_IMPORT_DESCRIPTORS {
        let off = base_off + i * 20;
        if off + 20 > data.len() {
            break;
        }
        let ilt_rva = u32_at(data, off).unwrap_or(0);
        let name_rva = u32_at(data, off + 12).unwrap_or(0);
        let iat_rva = u32_at(data, off + 16).unwrap_or(0);
        if ilt_rva == 0 && name_rva == 0 && iat_rva == 0 {
            break;
        }
        let Some(name_off) = pe.rva_to_off(name_rva, data.len()) else {
            continue;
        };
        let Some(dll_orig) = read_cstr(data, name_off, 512) else {
            continue;
        };
        let dll_lower = dll_orig.to_ascii_lowercase();
        unique_libs.insert(dll_lower.clone());

        let thunk_rva = if ilt_rva != 0 { ilt_rva } else { iat_rva };
        let Some(mut thunk_off) = pe.rva_to_off(thunk_rva, data.len()) else {
            continue;
        };
        let step = if pe.pe64 { 8 } else { 4 };
        let ord_flag = if pe.pe64 { 1u64 << 63 } else { 1u64 << 31 };

        for _ in 0..MAX_IMPORTS_PER_DLL {
            if thunk_off + step > data.len() {
                break;
            }
            let val = if pe.pe64 {
                u64_at(data, thunk_off).unwrap_or(0)
            } else {
                u32_at(data, thunk_off).unwrap_or(0) as u64
            };
            thunk_off += step;
            if val == 0 {
                break;
            }
            key_buf.clear();
            key_buf.push_str(&dll_lower);
            key_buf.push(':');
            if (val & ord_flag) != 0 {
                let ord = (val & 0xffff) as u16;
                if let Some(resolved) = super::ordlookup::resolve(&dll_lower, ord) {
                    key_buf.push_str(resolved);
                } else {
                    key_buf.push_str(dll_orig);
                    key_buf.push_str(":ordinal");
                    key_buf.push_str(&ord.to_string());
                }
            } else {
                let hint_rva = (val & 0x7fff_ffff) as u32;
                let Some(hint_off) = pe.rva_to_off(hint_rva, data.len()) else {
                    continue;
                };
                if hint_off + 2 >= data.len() {
                    continue;
                }
                let Some(fname) = read_cstr(data, hint_off + 2, 10_000) else {
                    continue;
                };
                key_buf.push_str(fname);
            }
            feature_hasher_add(&mut out[258..1282], key_buf.as_bytes(), 1.0, false);
            total_imports += 1;
        }
    }

    if unique_libs.is_empty() && total_imports == 0 {
        return;
    }
    out[0] = total_imports as f32;
    out[1] = unique_libs.len() as f32;
    for lib in &unique_libs {
        feature_hasher_add(&mut out[2..258], lib.as_bytes(), 1.0, false);
    }
}

fn extract_exports(data: &[u8], pe: &ParsedPe, out: &mut [f32]) {
    debug_assert_eq!(out.len(), 129);
    let (exp_rva, exp_size) = pe.data_dirs[0];
    if exp_rva == 0 || exp_size == 0 {
        return;
    }
    let Some(off) = pe.rva_to_off(exp_rva, data.len()) else {
        return;
    };
    if off + 40 > data.len() {
        return;
    }
    let ordinal_base = u32_at(data, off + 16).unwrap_or(1);
    let num_funcs = (u32_at(data, off + 20).unwrap_or(0) as usize).min(MAX_EXPORTS);
    let num_names = (u32_at(data, off + 24).unwrap_or(0) as usize).min(MAX_EXPORTS);
    let names_rva = u32_at(data, off + 32).unwrap_or(0);
    let ords_rva = u32_at(data, off + 36).unwrap_or(0);

    let mut named_ords: HashSet<u32> = HashSet::new();
    let mut count = 0usize;

    if let (Some(names_off), Some(ords_off)) = (pe.rva_to_off(names_rva, data.len()), pe.rva_to_off(ords_rva, data.len())) {
        for i in 0..num_names {
            let Some(nrva) = u32_at(data, names_off + i * 4) else { break };
            let ord_idx = u16_at(data, ords_off + i * 2).unwrap_or(0) as u32;
            if let Some(noff) = pe.rva_to_off(nrva, data.len()) {
                if let Some(name) = read_cstr(data, noff, 10_000) {
                    feature_hasher_add(&mut out[1..129], name.as_bytes(), 1.0, true);
                    named_ords.insert(ord_idx);
                    count += 1;
                }
            }
        }
    }

    // Unnamed ordinal-only exports
    for idx in 0..num_funcs {
        if !named_ords.contains(&(idx as u32)) {
            let s = format!("ordinal{}", ordinal_base.saturating_add(idx as u32));
            feature_hasher_add(&mut out[1..129], s.as_bytes(), 1.0, true);
            count += 1;
        }
    }

    if count > 0 {
        // Match thrember_features.py line 559 (`len(exports_hashed)` == 128.0 whenever non-empty)
        out[0] = 128.0;
    }
}

fn extract_data_dirs(data: &[u8], pe: &ParsedPe, out: &mut [f32]) {
    debug_assert_eq!(out.len(), 34);
    // Match thrember_features.py line 873: first 15 directories (0..15, skipping RESERVED index 15)
    for i in 0..15 {
        let (va, size) = pe.data_dirs[i];
        out[2 * i] = size as f32;
        out[2 * i + 1] = va as f32;
    }
    // has_relocs: BASERELOC (index 5) maps into file with at least one 8-byte block
    let (rel_va, rel_sz) = pe.data_dirs[5];
    let has_relocs = rel_va != 0 && rel_sz >= 8 && pe.rva_to_off(rel_va, data.len()).is_some();
    out[32] = if has_relocs { 1.0 } else { 0.0 };
    // has_dynamic_relocs: LoadConfig (index 10) DynamicValueRelocTable offset/section non-zero
    let (lc_va, lc_sz) = pe.data_dirs[10];
    let mut has_dyn = false;
    if lc_va != 0 && lc_sz >= 0x90 {
        if let Some(lc_off) = pe.rva_to_off(lc_va, data.len()) {
            let dyn_off_field = if pe.pe64 { 0xb8 } else { 0x80 };
            if lc_off + dyn_off_field + 4 <= data.len() {
                has_dyn = u32_at(data, lc_off + dyn_off_field).unwrap_or(0) != 0;
            }
        }
    }
    out[33] = if has_dyn { 1.0 } else { 0.0 };
}

fn extract_rich_header(data: &[u8], pe: &ParsedPe, out: &mut [f32]) {
    debug_assert_eq!(out.len(), 33);
    let end = pe.pe_off.min(data.len()).min(4096);
    if end <= 0x80 {
        return;
    }
    let slice = &data[0x80..end];
    let Some(rich_rel) = memchr::memmem::find(slice, b"Rich") else {
        return;
    };
    let rich_off = 0x80 + rich_rel;
    let Some(key) = u32_at(data, rich_off + 4) else {
        return;
    };
    let dans_enc = u32::from_le_bytes(*b"DanS") ^ key;

    // Scan backwards on 4-byte boundary for encrypted "DanS"
    let mut cur = rich_off;
    let mut dans_off = None;
    while cur >= 0x84 {
        cur -= 4;
        if u32_at(data, cur) == Some(dans_enc) {
            dans_off = Some(cur);
            break;
        }
    }
    let Some(start) = dans_off else {
        return;
    };
    // Skip "DanS" + 3 padding DWORDs (16 bytes total)
    let mut pos = start + 16;
    let mut num_pairs = 0usize;
    while pos + 8 <= rich_off {
        let comp_id = u32_at(data, pos).unwrap_or(0) ^ key;
        let count = u32_at(data, pos + 4).unwrap_or(0) ^ key;
        let key_str = comp_id.to_string();
        feature_hasher_add(&mut out[1..33], key_str.as_bytes(), count as f64, true);
        num_pairs += 1;
        pos += 8;
    }
    out[0] = num_pairs as f32;
}

/// Populate the most common structural PE warnings matching `pefile_warnings.txt` indices.
fn extract_pe_warnings(data: &[u8], pe: &ParsedPe, out: &mut [f32]) {
    debug_assert_eq!(out.len(), 88);
    let mut count = 0u32;
    let mut set_warn = |idx: usize| {
        if idx < 87 && out[idx] == 0.0 {
            out[idx] = 1.0;
            count += 1;
        }
    };

    // Index 76: "Suspicious NumberOfRvaAndSizes in the Optional Header..."
    if pe.num_rva_and_sizes > 16 {
        set_warn(76);
    }
    // Index 61: "Possibly corrupt file. AddressOfEntryPoint lies outside the file..."
    if pe.entry_point != 0 && pe.rva_to_off(pe.entry_point, data.len()).is_none() {
        set_warn(61);
    }
    // Index 79: "The FileAlignment is not a power of 2..." / suspicious alignment
    if pe.file_alignment > 0 && !pe.file_alignment.is_power_of_two() {
        set_warn(79);
    }
    // Check section raw bounds exceeding file size (index 30: "Error parsing section..." / truncated)
    for s in &pe.sections {
        if s.raw_size > 0 && (s.raw_ptr as usize).saturating_add(s.raw_size as usize) > data.len() {
            set_warn(30);
        }
    }
    out[87] = count as f32;
}
