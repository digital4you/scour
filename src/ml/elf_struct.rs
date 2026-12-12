//! Pure-Rust ELF32/ELF64 structural anomaly inspector for Stage-2 Gray-Zone refinement.
//!
//! Zero external crates, bounds-checked, fuzz-safe. Catches structural traits that
//! generic byte histograms miss: RWX `PT_LOAD` segments, executable `PT_GNU_STACK`,
//! stripped section header tables (`e_shnum == 0`), UPX/packer sections, high-entropy
//! trailing ELF overlays, and statically-linked implant APIs.

use super::features::shannon_entropy_bytes;

#[derive(Clone, Debug, Default)]
pub struct ElfStructSignals {
    pub score_delta: f32,
    pub signals: Vec<&'static str>,
}

#[inline]
fn u16_endian(b: &[u8], off: usize, le: bool) -> Option<u16> {
    let arr: [u8; 2] = b.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(if le { u16::from_le_bytes(arr) } else { u16::from_be_bytes(arr) })
}

#[inline]
fn u32_endian(b: &[u8], off: usize, le: bool) -> Option<u32> {
    let arr: [u8; 4] = b.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(if le { u32::from_le_bytes(arr) } else { u32::from_be_bytes(arr) })
}

#[inline]
fn u64_endian(b: &[u8], off: usize, le: bool) -> Option<u64> {
    let arr: [u8; 8] = b.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(if le { u64::from_le_bytes(arr) } else { u64::from_be_bytes(arr) })
}

/// Inspect raw ELF bytes for high-precision structural malware anomalies.
pub fn analyze_elf_structure(data: &[u8]) -> ElfStructSignals {
    let mut out = ElfStructSignals::default();
    if data.len() < 64 || !data.starts_with(b"\x7fELF") {
        return out;
    }
    let class = data[4]; // 1 = ELF32, 2 = ELF64
    let endian = data[5]; // 1 = LE, 2 = BE
    if !matches!(class, 1 | 2) || !matches!(endian, 1 | 2) {
        return out;
    }
    let is64 = class == 2;
    let le = endian == 1;

    let (e_phoff, e_shoff, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = if is64 {
        let Some(phoff) = u64_endian(data, 32, le) else { return out };
        let Some(shoff) = u64_endian(data, 40, le) else { return out };
        let Some(phent) = u16_endian(data, 54, le) else { return out };
        let Some(phnum) = u16_endian(data, 56, le) else { return out };
        let Some(shent) = u16_endian(data, 58, le) else { return out };
        let Some(shnum) = u16_endian(data, 60, le) else { return out };
        let Some(shstr) = u16_endian(data, 62, le) else { return out };
        (phoff as usize, shoff as usize, phent as usize, phnum as usize, shent as usize, shnum as usize, shstr as usize)
    } else {
        let Some(phoff) = u32_endian(data, 28, le) else { return out };
        let Some(shoff) = u32_endian(data, 32, le) else { return out };
        let Some(phent) = u16_endian(data, 42, le) else { return out };
        let Some(phnum) = u16_endian(data, 44, le) else { return out };
        let Some(shent) = u16_endian(data, 46, le) else { return out };
        let Some(shnum) = u16_endian(data, 48, le) else { return out };
        let Some(shstr) = u16_endian(data, 50, le) else { return out };
        (phoff as usize, shoff as usize, phent as usize, phnum as usize, shent as usize, shnum as usize, shstr as usize)
    };

    const PT_LOAD: u32 = 1;
    const PT_INTERP: u32 = 3;
    const PT_GNU_STACK: u32 = 0x6474_e551;
    const PF_X: u32 = 1;
    const PF_W: u32 = 2;
    const PF_R: u32 = 4;

    let mut has_rwx_load = false;
    let mut has_exec_stack = false;
    let mut has_interp = false;
    let mut max_end: usize = if is64 { 64 } else { 52 };

    let ph_cap = e_phnum.min(128);
    if e_phoff > 0 && e_phentsize >= if is64 { 56 } else { 32 } {
        let ph_table_end = e_phoff.saturating_add(ph_cap.saturating_mul(e_phentsize));
        if ph_table_end <= data.len() {
            max_end = max_end.max(ph_table_end);
        }
        for i in 0..ph_cap {
            let off = e_phoff.saturating_add(i.saturating_mul(e_phentsize));
            if off.saturating_add(e_phentsize) > data.len() {
                break;
            }
            let p_type = u32_endian(data, off, le).unwrap_or(0);
            let (p_flags, p_offset, p_filesz) = if is64 {
                (
                    u32_endian(data, off + 4, le).unwrap_or(0),
                    u64_endian(data, off + 8, le).unwrap_or(0) as usize,
                    u64_endian(data, off + 32, le).unwrap_or(0) as usize,
                )
            } else {
                (
                    u32_endian(data, off + 24, le).unwrap_or(0),
                    u32_endian(data, off + 4, le).unwrap_or(0) as usize,
                    u32_endian(data, off + 16, le).unwrap_or(0) as usize,
                )
            };
            if p_type == PT_LOAD {
                if (p_flags & (PF_R | PF_W | PF_X)) == (PF_R | PF_W | PF_X) {
                    has_rwx_load = true;
                }
                let seg_end = p_offset.saturating_add(p_filesz);
                if seg_end <= data.len() {
                    max_end = max_end.max(seg_end);
                }
            } else if p_type == PT_INTERP {
                has_interp = true;
            } else if p_type == PT_GNU_STACK && (p_flags & PF_X) != 0 {
                has_exec_stack = true;
            }
        }
    }

    // Inspect section headers for packer names and true end-of-ELF
    let mut has_packer_sec = memchr::memmem::find(&data[..data.len().min(65536)], b"UPX!").is_some();
    let sh_cap = e_shnum.min(256);
    if e_shoff > 0 && sh_cap > 0 && e_shentsize >= if is64 { 64 } else { 40 } {
        let sh_table_end = e_shoff.saturating_add(sh_cap.saturating_mul(e_shentsize));
        if sh_table_end <= data.len() {
            max_end = max_end.max(sh_table_end);
        }
        // Locate .shstrtab
        let shstr_slice: Option<&[u8]> = if e_shstrndx < sh_cap {
            let so = e_shoff.saturating_add(e_shstrndx.saturating_mul(e_shentsize));
            if so.saturating_add(e_shentsize) <= data.len() {
                let (st_off, st_sz) = if is64 {
                    (
                        u64_endian(data, so + 24, le).unwrap_or(0) as usize,
                        u64_endian(data, so + 32, le).unwrap_or(0) as usize,
                    )
                } else {
                    (
                        u32_endian(data, so + 16, le).unwrap_or(0) as usize,
                        u32_endian(data, so + 20, le).unwrap_or(0) as usize,
                    )
                };
                data.get(st_off..st_off.saturating_add(st_sz.min(65536)))
            } else {
                None
            }
        } else {
            None
        };

        for i in 0..sh_cap {
            let off = e_shoff.saturating_add(i.saturating_mul(e_shentsize));
            if off.saturating_add(e_shentsize) > data.len() {
                break;
            }
            let sh_name = u32_endian(data, off, le).unwrap_or(0) as usize;
            let sh_type = u32_endian(data, off + 4, le).unwrap_or(0);
            let (s_off, s_sz) = if is64 {
                (
                    u64_endian(data, off + 24, le).unwrap_or(0) as usize,
                    u64_endian(data, off + 32, le).unwrap_or(0) as usize,
                )
            } else {
                (
                    u32_endian(data, off + 16, le).unwrap_or(0) as usize,
                    u32_endian(data, off + 20, le).unwrap_or(0) as usize,
                )
            };
            // SHT_NOBITS == 8 occupies no file bytes
            if sh_type != 8 {
                let end = s_off.saturating_add(s_sz);
                if end <= data.len() {
                    max_end = max_end.max(end);
                }
            }
            if let Some(st) = shstr_slice
                && sh_name < st.len()
            {
                let rest = &st[sh_name..];
                let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len().min(32));
                let name = &rest[..end];
                if name.starts_with(b"UPX")
                    || name.eq_ignore_ascii_case(b".packed")
                    || name.eq_ignore_ascii_case(b".enigma")
                    || name.eq_ignore_ascii_case(b"MPRESS")
                {
                    has_packer_sec = true;
                }
            }
        }
    }

    // Detect clean Go/Rust runtime metadata so legitimate stripped Go/Rust system tools (e.g. rootlesskit, docker)
    // do not receive spurious static-binary penalties.
    let head_scan = &data[..data.len().min(1 << 20)];
    let is_go_or_rust = memchr::memmem::find(head_scan, b"\xff Go buildinf:").is_some()
        || memchr::memmem::find(head_scan, b".gopclntab").is_some()
        || memchr::memmem::find(head_scan, b"rustc/").is_some();

    if has_rwx_load {
        out.score_delta += 0.08;
        out.signals.push("elf_rwx_load_segment");
    }
    if has_exec_stack {
        out.score_delta += 0.04;
        out.signals.push("elf_exec_stack");
    }
    if e_shnum == 0 && e_phnum >= 2 {
        out.score_delta += 0.07;
        out.signals.push("elf_stripped_section_table");
    }
    if has_packer_sec {
        out.score_delta += 0.07;
        out.signals.push("elf_packer_section");
    }

    // High-entropy trailing overlay beyond declared ELF segments/sections
    if max_end < data.len() {
        let ov = &data[max_end..];
        if ov.len() >= 4096 && shannon_entropy_bytes(&ov[..ov.len().min(1 << 20)]) >= 7.2 {
            out.score_delta += 0.08;
            out.signals.push("elf_high_entropy_overlay");
        }
    }

    // Static ELF (non-Go/Rust) with multiple high-risk implant markers
    if !has_interp && !is_go_or_rust && e_phnum >= 2 {
        let scan = &data[..data.len().min(512 << 10)];
        let markers: &[&[u8]] = &[
            b"/etc/ld.so.preload",
            b"memfd_create",
            b"stratum+tcp",
            b"xmrig",
            b"/dev/shm/",
            b"authorized_keys",
            b"/proc/self/exe",
            b"ptrace",
        ];
        let hits = markers
            .iter()
            .filter(|m| memchr::memmem::find(scan, m).is_some())
            .count();
        if hits >= 2 {
            out.score_delta += 0.08;
            out.signals.push("elf_static_implant_markers");
        }
    }

    out
}
