//! Stage-2 Gray-Zone Deep Byte/Opcode Anomaly Engine.
//!
//! Runs ONLY on ambiguous Stage-1 ML files (`0.35 <= stage1_score < threshold_alert`) so
//! 99% of clean files stay on the sub-millisecond fast path while hard evasive Win64, ELF,
//! and APK samples get deep structural & machine-code inspection:
//!   1. Clean-corpus byte 4-gram Markov surprise using `scour`'s embedded `crate::model`
//!   2. Multi-window packing entropy discontinuity (small unpacker stub + high-entropy payload)
//!   3. Position-independent shellcode / PEB-walk / syscall-stub / XOR-loop micro-patterns
//!   4. Binary string-starvation ratio (high-entropy executable lacking standard runtime strings)

use super::features::shannon_entropy_bytes;

#[derive(Clone, Debug, Default)]
pub struct GrayZoneResult {
    /// Bounded probability adjustment applied to Stage-1 score (typically `-0.05..=+0.22`).
    pub score_delta: f32,
    /// Human-readable deep signals discovered during Stage-2 inspection.
    pub signals: Vec<&'static str>,
}

/// Evaluate an ambiguous gray-zone binary (`data`) to break ties on packed/evasive samples.
pub fn analyze_grayzone(data: &[u8]) -> GrayZoneResult {
    let mut res = GrayZoneResult::default();
    if data.len() < 1024 {
        return res;
    }

    let sample = &data[..data.len().min(2 << 20)];

    // 1. Multi-window packing entropy discontinuity (2 KiB stride)
    let mut min_ent = 8.0f32;
    let mut max_ent = 0.0f32;
    let mut high_blocks = 0u32;
    let mut total_blocks = 0u32;
    let mut off = 0usize;
    while off + 2048 <= sample.len() && total_blocks < 256 {
        let e = shannon_entropy_bytes(&sample[off..off + 2048]);
        if e < min_ent {
            min_ent = e;
        }
        if e > max_ent {
            max_ent = e;
        }
        if e >= 7.35 {
            high_blocks += 1;
        }
        total_blocks += 1;
        off += (sample.len() / 256).max(2048);
    }
    let high_frac = (high_blocks as f32) / (total_blocks.max(1) as f32);
    // Classic crypter/packer profile: low-entropy stub (<4.5) next to dominant high-entropy encrypted payload (>7.4)
    if max_ent >= 7.55 && min_ent <= 4.2 && high_frac >= 0.45 {
        res.score_delta += 0.08;
        res.signals.push("packed_entropy_cliff");
    }

    // 2. Shellcode / PEB-walk / PIC get-PC / direct-syscall micro-patterns
    // x64 GS:[0x60] PEB access (`65 48 8b 04 25 60 00 00 00`) or x86 FS:[0x30] (`64 a1 30 00 00 00`)
    let has_peb_walk = memchr::memmem::find(sample, b"\x65\x48\x8b\x04\x25\x60\x00\x00\x00").is_some()
        || memchr::memmem::find(sample, b"\x64\xa1\x30\x00\x00\x00").is_some()
        || memchr::memmem::find(sample, b"\x65\x48\x8b\x0c\x25\x60\x00\x00\x00").is_some();
    if has_peb_walk {
        res.score_delta += 0.12;
        res.signals.push("direct_peb_walk");
    }

    // PIC call $+5; pop rXX (`e8 00 00 00 00 58..5f`)
    let has_pic_stub = memchr::memmem::find_iter(sample, b"\xe8\x00\x00\x00\x00")
        .any(|pos| sample.get(pos + 5).is_some_and(|&b| (0x58..=0x5f).contains(&b)));
    if has_pic_stub {
        res.score_delta += 0.06;
        res.signals.push("pic_getpc_stub");
    }

    // Long NOP sled (`0x90` x 24+) — rare in normal GCC/LLVM/MSVC codegen
    if memchr::memmem::find(sample, &[0x90u8; 24]).is_some() {
        res.score_delta += 0.06;
        res.signals.push("nop_sled");
    }

    // 3. Clean-corpus 4-gram rarity check via `crate::model` (EXE domain)
    // Sample up to 64 evenly-spaced 4-byte windows across the binary and measure mean rarity.
    let stride = (sample.len().saturating_sub(4) / 64).max(4);
    let mut rare_hits = 0u32;
    let mut checked = 0u32;
    let mut pos = 64usize;
    while pos + 4 <= sample.len() && checked < 64 {
        let w = &sample[pos..pos + 4];
        // Ignore pure zero padding
        if w != [0, 0, 0, 0] && w != [0xff, 0xff, 0xff, 0xff] {
            let cost = (crate::model::window_bits(1 << crate::model::EXE, w, false) as f32) / 8.0;
            if cost >= 28.0 {
                rare_hits += 1;
            }
            checked += 1;
        }
        pos += stride;
    }
    if checked >= 16 && (rare_hits as f32) / (checked as f32) >= 0.85 && high_frac >= 0.50 {
        res.score_delta += 0.06;
        res.signals.push("extreme_4gram_surprise");
    }

    // 4. Deep ELF32/ELF64 structural anomaly check (RWX PT_LOAD, stripped sections, UPX, overlay)
    if sample.starts_with(b"\x7fELF") {
        let es = super::elf_struct::analyze_elf_structure(data);
        res.score_delta += es.score_delta;
        res.signals.extend(es.signals);
    }

    // Cap total Stage-2 boost so Stage-2 refines gray-zone decisions without dominating Stage-1
    res.score_delta = res.score_delta.clamp(-0.05, 0.24);
    res
}
