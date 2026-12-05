//! ELF structural and Linux-malware behavioral heuristics.
//!
//! Structural packing signals (sectionless binary, RWX `PT_LOAD`, high-entropy static binary)
//! belong to `Family::Elf` and are capped at `ELF_CAP` (below threshold), matching `pe.rs`:
//! legitimate packed/stripped binaries never trigger alone. High-confidence Linux behavioral
//! combinations (botkiller `/proc/%d/*` + competitor list/persistence, embedded `@reboot`
//! persistence + self-updater, kernel-thread masquerading, cryptominer stratum+xmrig) score
//! independently and are validated against `/usr/*` system binaries.

use super::{Collector, Sig};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use std::sync::OnceLock;

const MAX_SCAN: usize = 8 << 20;
const MAX_ENTROPY_BYTES: usize = 256 << 10;
const PACKED_ENTROPY: f32 = 7.2;

const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;
const PF_RWX: u32 = 7;

const PROC_SELF: u32 = 1 << 0;
const PROC_PID_EXE: u32 = 1 << 1;
const PROC_PID_META: u32 = 1 << 2;
const COMP_BOT: u32 = 1 << 3;
const PERSIST_CRON: u32 = 1 << 4;
const PERSIST_RC: u32 = 1 << 5;
const PERSIST_PRELOAD: u32 = 1 << 6;
const PERSIST_SSH: u32 = 1 << 7;
const EMB_DL: u32 = 1 << 8;
const SELF_UPD: u32 = 1 << 9;
const KTHREAD_MASQ: u32 = 1 << 10;
const STRATUM: u32 = 1 << 11;
const MINER_ID: u32 = 1 << 12;
const MEMFD: u32 = 1 << 13;
const SELF_FD: u32 = 1 << 14;

const ELF_MARKERS: &[(&str, u32)] = &[
    ("/proc/self/exe", PROC_SELF),
    ("/proc/%d/exe", PROC_PID_EXE), ("/proc/%s/exe", PROC_PID_EXE),
    ("/proc/%d/maps", PROC_PID_META), ("/proc/%d/comm", PROC_PID_META), ("/proc/%d/cmdline", PROC_PID_META),
    ("bashlite", COMP_BOT), ("brickerbot", COMP_BOT), ("dvrhelper", COMP_BOT),
    ("cpuminer", COMP_BOT), ("kdevtmpfsi", COMP_BOT), ("kinsing", COMP_BOT),
    ("crontab -l", PERSIST_CRON), ("@reboot ", PERSIST_CRON),
    ("/etc/rc.local", PERSIST_RC), ("update-rc.d ", PERSIST_RC),
    ("/etc/ld.so.preload", PERSIST_PRELOAD),
    ("authorized_keys", PERSIST_SSH),
    ("wget -q", EMB_DL), ("curl -s", EMB_DL), ("tftp -r", EMB_DL), ("tftp -g", EMB_DL), ("busybox wget", EMB_DL),
    ("> /proc/self/exe", SELF_UPD), ("chmod +x /proc/self/exe", SELF_UPD), ("chmod +x .upd", SELF_UPD),
    ("[watchdog/0]", KTHREAD_MASQ), ("[kworker/u", KTHREAD_MASQ), ("[migration/0]", KTHREAD_MASQ),
    ("stratum+tcp://", STRATUM), ("stratum+ssl://", STRATUM),
    ("xmrig", MINER_ID), ("randomx", MINER_ID), ("cryptonight", MINER_ID), ("--donate-level", MINER_ID),
    ("memfd_create", MEMFD),
    ("/proc/self/fd/", SELF_FD),
];

fn elf_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(ELF_MARKERS.iter().map(|m| m.0))
            .expect("static elf heuristic markers")
    })
}

fn rd16(b: &[u8], o: usize, be: bool) -> Option<u16> {
    let s = b.get(o..o.checked_add(2)?)?;
    Some(if be { u16::from_be_bytes([s[0], s[1]]) } else { u16::from_le_bytes([s[0], s[1]]) })
}

fn rd32(b: &[u8], o: usize, be: bool) -> Option<u32> {
    let s = b.get(o..o.checked_add(4)?)?;
    Some(if be { u32::from_be_bytes([s[0], s[1], s[2], s[3]]) } else { u32::from_le_bytes([s[0], s[1], s[2], s[3]]) })
}

fn rd64(b: &[u8], o: usize, be: bool) -> Option<u64> {
    let s = b.get(o..o.checked_add(8)?)?;
    let a = [s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]];
    Some(if be { u64::from_be_bytes(a) } else { u64::from_le_bytes(a) })
}

pub(super) fn inspect(c: &mut Collector, data: &[u8], d: usize) {
    if data.len() < 64 || !data.starts_with(b"\x7fELF") {
        return;
    }
    let cls = data[4];
    let ei_data = data[5];
    if !matches!(cls, 1 | 2) || !matches!(ei_data, 1 | 2) {
        return;
    }
    let be = ei_data == 2;

    let (phoff, phent, phnum, shnum) = if cls == 1 {
        let Some(po) = rd32(data, 28, be) else { return };
        let Some(pe) = rd16(data, 42, be) else { return };
        let Some(pn) = rd16(data, 44, be) else { return };
        let Some(sn) = rd16(data, 48, be) else { return };
        (po as usize, pe as usize, (pn as usize).min(64), sn)
    } else {
        let Some(po) = rd64(data, 32, be).and_then(|v| usize::try_from(v).ok()) else { return };
        let Some(pe) = rd16(data, 54, be) else { return };
        let Some(pn) = rd16(data, 56, be) else { return };
        let Some(sn) = rd16(data, 60, be) else { return };
        (po, pe as usize, (pn as usize).min(64), sn)
    };

    let mut nload = 0usize;
    let mut has_interp = false;
    let mut rwx_load = false;
    if phent >= 32 && phent <= 64 {
        for i in 0..phnum {
            let Some(off) = phoff.checked_add(i * phent) else { break };
            if off.saturating_add(phent) > data.len() {
                break;
            }
            let p_type = rd32(data, off, be).unwrap_or(0);
            if p_type == PT_INTERP {
                has_interp = true;
            } else if p_type == PT_LOAD {
                nload += 1;
                let p_flags = rd32(data, off + if cls == 1 { 24 } else { 4 }, be).unwrap_or(0);
                if (p_flags & PF_RWX) == PF_RWX {
                    rwx_load = true;
                }
            }
        }
    }

    // Structural signals (capped at ELF_CAP < THRESHOLD)
    if shnum == 0 && nload > 0 {
        c.add_at(Sig::ElfSectionless, &format!("e_shnum == 0 ({nload} PT_LOAD segments)"), d);
    }
    if rwx_load {
        c.add_at(Sig::ElfRwxLoad, "PT_LOAD segment is readable, writable, and executable", d);
    }
    if !has_interp && (shnum == 0 || nload <= 2) && data.len() >= 4096 {
        let sample = &data[..data.len().min(MAX_ENTROPY_BYTES)];
        let e = crate::containers::shannon_entropy(sample);
        if e >= PACKED_ENTROPY {
            c.add_at(Sig::ElfPackedStatic, &format!("static ELF with entropy {e:.2} ({nload} PT_LOAD, shnum {shnum})"), d);
        }
    }

    // Behavioral Linux malware indicators (single fast Aho-Corasick pass)
    let scan = &data[..data.len().min(MAX_SCAN)];
    let mut seen = 0u32;
    let mut comp_mask = 0u32;
    for m in elf_ac().find_iter(scan) {
        let idx = m.pattern().as_usize();
        let (_, flag) = ELF_MARKERS[idx];
        seen |= flag;
        if flag == COMP_BOT {
            comp_mask |= 1u32 << ((idx as u32) & 31);
        }
    }

    if seen == 0 {
        return;
    }

    // 1. /proc botkiller / process scanner (needs /proc/self/exe + /proc/%d/exe + /proc/%d/{maps,comm,cmdline})
    let has_botkiller = seen & PROC_SELF != 0 && seen & PROC_PID_EXE != 0 && seen & PROC_PID_META != 0;
    if has_botkiller {
        c.add_at(Sig::ElfBotkiller, "/proc/self/exe + /proc/%d/exe + /proc/%d/{maps,comm,cmdline}", d);
    }
    // Competitor botkiller list (2+ rival bot/miner names, or 1+ paired with botkiller)
    let n_comp = comp_mask.count_ones();
    if (n_comp >= 2 && seen & (PROC_SELF | PROC_PID_EXE | PROC_PID_META) != 0) || (n_comp >= 1 && has_botkiller) {
        c.add_at(Sig::ElfCompetitorKiller, &format!("botkiller referencing {n_comp} rival malware/miner names"), d);
    }

    // 2. Embedded Linux persistence + self-updater / downloader
    let has_persist = (seen & PERSIST_CRON != 0 && memchr::memmem::find(scan, b"@reboot").is_some())
        || seen & PERSIST_RC != 0
        || seen & PERSIST_PRELOAD != 0
        || seen & PERSIST_SSH != 0;
    if has_persist && (seen & (EMB_DL | SELF_UPD) != 0 || has_botkiller) {
        let why = if seen & SELF_UPD != 0 {
            "embedded persistence + /proc/self/exe self-updater"
        } else if seen & EMB_DL != 0 {
            "embedded persistence + shell downloader (wget/curl/tftp)"
        } else {
            "embedded persistence + /proc botkiller"
        };
        c.add_at(Sig::ElfEmbeddedPersist, why, d);
    }

    // 3. Fake kernel-thread process masquerading
    if seen & KTHREAD_MASQ != 0 && (seen & (PROC_SELF | PERSIST_CRON | PERSIST_RC | EMB_DL | SELF_UPD) != 0) {
        c.add_at(Sig::ElfKernelMasq, "fake kernel thread name ([watchdog/0] / [kworker]) with /proc or persistence", d);
    }

    // 4. Cryptominer ELF
    if seen & STRATUM != 0 && seen & MINER_ID != 0 {
        c.add_at(Sig::ElfMiner, "stratum+tcp/ssl pool protocol + xmrig/cryptonight/randomx", d);
    }

    // 5. Fileless memfd_create execution combined with downloader or persistence
    if seen & MEMFD != 0 && seen & SELF_FD != 0 && (seen & (EMB_DL | PERSIST_CRON | PERSIST_RC | PERSIST_PRELOAD) != 0 || shnum == 0) {
        c.add_at(Sig::ElfMemfdExec, "memfd_create + /proc/self/fd/ fileless execution", d);
    }
}
