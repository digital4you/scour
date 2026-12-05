//! JAR / Java archive heuristics: evaluates high-signal malicious patterns inside individual
//! `.class` files (so large benign library JARs with unrelated classes never cross-contaminate)
//! and embedded executable/script payloads dropped by a JAR.

use super::{Collector, Sig};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use std::sync::OnceLock;

const MAX_CLASS_SCAN: usize = 512 << 10;

const EXEC: u32 = 1 << 0;
const WIN_SHELL: u32 = 1 << 1;
const NET: u32 = 1 << 2;
const WEBHOOK: u32 = 1 << 3;
const DYNLOAD: u32 = 1 << 4;
const CRYPTO: u32 = 1 << 5;
const MINER: u32 = 1 << 6;
const STEAL_CTX: u32 = 1 << 7;
const TMP_STAGE: u32 = 1 << 8;
const SCREEN_SPY: u32 = 1 << 9;
const URL_API: u32 = 1 << 10;

const JAR_MARKERS: &[(&str, u32)] = &[
    ("java/lang/ProcessBuilder", EXEC),
    ("java/lang/Runtime", EXEC),
    ("powershell", WIN_SHELL), ("cmd.exe", WIN_SHELL), ("wscript", WIN_SHELL), ("mshta", WIN_SHELL),
    ("java/net/HttpURLConnection", NET), ("java/net/Socket", NET),
    ("java/net/URL", URL_API),
    ("discord.com/api/webhooks/", WEBHOOK), ("api.telegram.org/bot", WEBHOOK),
    ("java/net/URLClassLoader", DYNLOAD), ("defineClass", DYNLOAD),
    ("javax/crypto/Cipher", CRYPTO), ("java/util/Base64", CRYPTO), ("java/util/zip/GZIPInputStream", CRYPTO),
    ("stratum+tcp://", MINER), ("stratum+ssl://", MINER), ("xmrig", MINER),
    ("Login Data", STEAL_CTX), ("Local State", STEAL_CTX), ("launcher_accounts.json", STEAL_CTX),
    ("appdata", STEAL_CTX),
    ("java.io.tmpdir", TMP_STAGE),
    ("createScreenCapture", SCREEN_SPY),
];

fn jar_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(JAR_MARKERS.iter().map(|m| m.0))
            .expect("static jar heuristic markers")
    })
}

#[derive(Default)]
pub(super) struct JarAcc {
    pub classes: u32,
    pub any_exec: bool,
    pub any_net: bool,
    pub embedded_payload: Option<String>,
    pub webhook_hit: Option<&'static str>,
    pub miner_hit: Option<&'static str>,
    /// Single-class co-occurrence of exec + Windows shell (powershell/cmd.exe/wscript/mshta)
    pub class_exec_shell: Option<&'static str>,
    /// Single-class co-occurrence of exec + network + (crypto or dynamic loader or stealer paths)
    pub class_net_exec_obf: bool,
    /// Single-class RAT/dropper: (exec + tmpdir + network + crypto/loader/stealer) OR (screen capture + Robot + network)
    pub class_dropper_rat: Option<&'static str>,
}

pub(super) fn note_member(acc: &mut JarAcc, name: &str) {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".class") {
        acc.classes = acc.classes.saturating_add(1);
    } else if acc.embedded_payload.is_none()
        && [".exe", ".ps1", ".vbs", ".vbe", ".bat", ".cmd", ".hta", ".elf"]
            .iter()
            .any(|ext| lower.ends_with(ext))
    {
        acc.embedded_payload = Some(super::clip(name, 80));
    }
}

pub(super) fn inspect_class(acc: &mut JarAcc, data: &[u8]) {
    if data.len() < 16 || !data.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) {
        return;
    }
    acc.classes = acc.classes.saturating_add(1);
    let scan = &data[..data.len().min(MAX_CLASS_SCAN)];
    let mut local = 0u32;
    let mut shell_hit: Option<&'static str> = None;
    for m in jar_ac().find_iter(scan) {
        let (pat, flag) = JAR_MARKERS[m.pattern().as_usize()];
        if flag == EXEC && pat == "java/lang/Runtime" && memchr::memmem::find(scan, b"getRuntime").is_none() {
            continue;
        }
        local |= flag;
        match flag {
            WIN_SHELL if shell_hit.is_none() => shell_hit = Some(pat),
            WEBHOOK if acc.webhook_hit.is_none() => acc.webhook_hit = Some(pat),
            MINER if acc.miner_hit.is_none() => acc.miner_hit = Some(pat),
            _ => {}
        }
    }
    if local & EXEC != 0 {
        acc.any_exec = true;
    }
    if local & NET != 0 {
        acc.any_net = true;
    }
    if local & EXEC != 0 && local & WIN_SHELL != 0 && acc.class_exec_shell.is_none() {
        acc.class_exec_shell = shell_hit;
    }
    // Single class combining exec + network + (crypto/Base64/dynamic loader/stealer paths)
    let has_net = local & NET != 0 || (local & URL_API != 0 && (memchr::memmem::find(scan, b"openStream").is_some() || memchr::memmem::find(scan, b"openConnection").is_some()));
    if local & EXEC != 0 && has_net && local & (CRYPTO | DYNLOAD | STEAL_CTX | WIN_SHELL) != 0 {
        acc.class_net_exec_obf = true;
    }
    if acc.class_dropper_rat.is_none() {
        if local & EXEC != 0 && local & TMP_STAGE != 0 && has_net && local & (CRYPTO | DYNLOAD | STEAL_CTX) != 0 {
            acc.class_dropper_rat = Some("single .class stages payload in java.io.tmpdir with network + crypto/loader + exec");
        } else if local & SCREEN_SPY != 0 && has_net && memchr::memmem::find(scan, b"java/awt/Robot").is_some() {
            acc.class_dropper_rat = Some("single .class combines java/awt/Robot.createScreenCapture with network exfiltration");
        }
    }
}

pub(super) fn finish(c: &mut Collector, acc: &JarAcc, depth: usize) {
    if acc.classes == 0 {
        return;
    }
    if let Some(wh) = acc.webhook_hit {
        c.add_at(Sig::JarWebhookStealer, &format!("Java class references {wh}"), depth);
    }
    if let Some(m) = acc.miner_hit {
        c.add_at(Sig::JarMiner, &format!("Java archive references cryptominer indicator {m}"), depth);
    }
    if let Some(sh) = acc.class_exec_shell {
        c.add_at(Sig::JarExecShell, &format!("single .class combines ProcessBuilder/Runtime.exec + {sh}"), depth);
    }
    if let Some(ref emb) = acc.embedded_payload {
        if acc.any_exec {
            c.add_at(Sig::JarEmbeddedExec, &format!("JAR embeds {emb} with ProcessBuilder/Runtime.exec"), depth);
        }
    }
    if acc.class_net_exec_obf {
        c.add_at(Sig::JarNetExec, "single .class combines ProcessBuilder/Runtime.exec + network + crypto/loader/shell", depth);
    }
    if let Some(detail) = acc.class_dropper_rat {
        c.add_at(Sig::JarDropperRat, detail, depth);
    }
}
