//! Mach-O stealer and C2 behavioral heuristics (macOS binaries uploaded to cloud services).

use super::{Collector, Sig};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use std::sync::OnceLock;

const MAX_SCAN: usize = 12 << 20;

const CRED: u32 = 1 << 0;
const SCRIPT_EXEC: u32 = 1 << 1;
const PERSIST: u32 = 1 << 2;
const EXFIL: u32 = 1 << 3;
const STEAL_CTX: u32 = 1 << 4;

const MACHO_MARKERS: &[(&str, u32)] = &[
    ("login.keychain", CRED), ("find-generic-password", CRED), ("security find-", CRED),
    ("dscl", CRED), ("security ", CRED),
    ("do shell script", SCRIPT_EXEC), ("osascript", SCRIPT_EXEC), ("/bin/sh", SCRIPT_EXEC),
    ("launchctl", PERSIST), ("LaunchAgents", PERSIST),
    ("curl ", EXFIL), ("/usr/bin/curl", EXFIL), ("curl\0", EXFIL),
    ("api.telegram.org/bot", EXFIL), ("discord.com/api/webhooks/", EXFIL),
    ("Cookies", STEAL_CTX), ("Exodus", STEAL_CTX), ("Electrum", STEAL_CTX),
    ("atomic", STEAL_CTX), ("base64", STEAL_CTX), ("AMOS", STEAL_CTX),
];

fn macho_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(false)
            .build(MACHO_MARKERS.iter().map(|m| m.0))
            .expect("static macho heuristic markers")
    })
}

pub(super) fn inspect(c: &mut Collector, data: &[u8], d: usize) {
    if data.len() < 32 {
        return;
    }
    let scan = &data[..data.len().min(MAX_SCAN)];
    let mut seen = 0u32;
    let mut cred_hits = 0u32;
    let mut ctx_hits = 0u32;
    for m in macho_ac().find_iter(scan) {
        let idx = m.pattern().as_usize();
        let (_, flag) = MACHO_MARKERS[idx];
        seen |= flag;
        if flag == CRED {
            cred_hits |= 1u32 << (idx as u32);
        } else if flag == STEAL_CTX {
            ctx_hits |= 1u32 << (idx as u32);
        }
    }
    // Case 1: Classic AppleScript/Keychain/dscl stealer + curl/exfil (e.g. AMOS)
    let has_apple_stealer = seen & CRED != 0
        && seen & EXFIL != 0
        && (seen & SCRIPT_EXEC != 0
            || (cred_hits.count_ones() >= 2 && seen & STEAL_CTX != 0)
            || (memchr::memmem::find(scan, b"dscl").is_some() && memchr::memmem::find(scan, b"AMOS").is_some()));
    // Case 2: Go/C2 Mach-O implant combining launchctl persistence + security/Keychain + /bin/sh + base64 + Cookies (e.g. VShell)
    let has_implant_stealer = seen & CRED != 0
        && seen & PERSIST != 0
        && seen & SCRIPT_EXEC != 0
        && ctx_hits.count_ones() >= 2;
    if has_apple_stealer || has_implant_stealer {
        c.add_at(
            Sig::MachoStealer,
            if has_apple_stealer {
                "Mach-O credential access (Keychain/dscl) with exfiltration/osascript"
            } else {
                "Mach-O implant combining launchctl + Keychain/security + /bin/sh + browser/wallet targets"
            },
            d,
        );
    }
}
