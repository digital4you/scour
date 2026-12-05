//! Android APK / DEX heuristics: inspects `AndroidManifest.xml` (binary AXML UTF-16LE and
//! UTF-8 string pools) and `classes*.dex` (`dex\n`) files inside a ZIP container. Only fires
//! when the archive contains BOTH `AndroidManifest.xml` and at least one `.dex` file, guaranteeing
//! zero false positives on Linux/Windows/Java/Office files.

use super::{Collector, Sig};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use std::sync::OnceLock;

const MAX_MANIFEST_SCAN: usize = 512 << 10;
const MAX_DEX_SCAN: usize = 4 << 20;
const MAX_DEX_FILES: u32 = 8;

// Manifest permission bitflags
const P_ACCESSIBILITY: u32 = 1 << 0;
const P_READ_SMS: u32 = 1 << 1;
const P_RECV_SMS: u32 = 1 << 2;
const P_SEND_SMS: u32 = 1 << 3;
const P_INSTALL_PKG: u32 = 1 << 4;
const P_OVERLAY: u32 = 1 << 5;
const P_DEV_ADMIN: u32 = 1 << 6;
const P_QUERY_PKGS: u32 = 1 << 7;
const P_BOOT: u32 = 1 << 8;
const P_RECORD_AUDIO: u32 = 1 << 9;
const P_CALL_LOG: u32 = 1 << 10;

// DEX API bitflags
const D_INMEM_DEX: u32 = 1 << 0;
const D_DEX_LOADER: u32 = 1 << 1;
const D_CIPHER: u32 = 1 << 2;
const D_ACCESSIBILITY: u32 = 1 << 3;
const D_GLOBAL_ACT: u32 = 1 << 4;
const D_SMS_MGR: u32 = 1 << 5;
const D_SEND_TEXT: u32 = 1 << 6;
const D_DEV_ADMIN: u32 = 1 << 7;
const D_MEDIA_PROJ: u32 = 1 << 8;
const D_NET: u32 = 1 << 9;
const D_WEBHOOK: u32 = 1 << 10;
const D_SU: u32 = 1 << 11;
const D_EXEC: u32 = 1 << 12;

const MANIFEST_PERMS: &[(&str, u32)] = &[
    ("BIND_ACCESSIBILITY_SERVICE", P_ACCESSIBILITY),
    ("READ_SMS", P_READ_SMS),
    ("RECEIVE_SMS", P_RECV_SMS),
    ("SEND_SMS", P_SEND_SMS),
    ("REQUEST_INSTALL_PACKAGES", P_INSTALL_PKG),
    ("SYSTEM_ALERT_WINDOW", P_OVERLAY),
    ("BIND_DEVICE_ADMIN", P_DEV_ADMIN),
    ("QUERY_ALL_PACKAGES", P_QUERY_PKGS),
    ("RECEIVE_BOOT_COMPLETED", P_BOOT),
    ("RECORD_AUDIO", P_RECORD_AUDIO),
    ("READ_CALL_LOG", P_CALL_LOG),
];

const DEX_APIS: &[(&str, u32)] = &[
    ("InMemoryDexClassLoader", D_INMEM_DEX),
    ("DexClassLoader", D_DEX_LOADER),
    ("javax/crypto/Cipher", D_CIPHER),
    ("AccessibilityService", D_ACCESSIBILITY),
    ("performGlobalAction", D_GLOBAL_ACT),
    ("SmsManager", D_SMS_MGR),
    ("sendTextMessage", D_SEND_TEXT),
    ("DeviceAdminReceiver", D_DEV_ADMIN),
    ("MediaProjection", D_MEDIA_PROJ),
    ("HttpURLConnection", D_NET),
    ("okhttp3", D_NET),
    ("api.telegram.org", D_WEBHOOK),
    ("discord.com/api/webhooks", D_WEBHOOK),
    ("/system/bin/su", D_SU),
    ("ProcessBuilder", D_EXEC),
    ("Runtime;->exec", D_EXEC),
];

fn manifest_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        let mut pats: Vec<Vec<u8>> = Vec::with_capacity(MANIFEST_PERMS.len() * 2);
        for (s, _) in MANIFEST_PERMS {
            // UTF-8 form
            pats.push(s.as_bytes().to_vec());
            // UTF-16LE form (binary Android AXML string pool)
            let mut u16le = Vec::with_capacity(s.len() * 2);
            for &b in s.as_bytes() {
                u16le.push(b);
                u16le.push(0);
            }
            pats.push(u16le);
        }
        AhoCorasickBuilder::new().build(&pats).expect("static apk manifest patterns")
    })
}

fn dex_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .build(DEX_APIS.iter().map(|p| p.0))
            .expect("static apk dex patterns")
    })
}

#[derive(Default)]
pub(super) struct ApkAcc {
    pub has_manifest: bool,
    pub dex_count: u32,
    pub perms: u32,
    pub dex_apis: u32,
    pub embedded_code: Option<String>,
}

pub(super) fn note_member(acc: &mut ApkAcc, name: &str) {
    if name == "AndroidManifest.xml" {
        acc.has_manifest = true;
    } else if acc.embedded_code.is_none()
        && (name.starts_with("assets/") || name.starts_with("res/raw/"))
        && [".dex", ".apk", ".jar", ".so"].iter().any(|ext| name.ends_with(ext))
    {
        acc.embedded_code = Some(super::clip(name, 80));
    }
}

pub(super) fn inspect_manifest(acc: &mut ApkAcc, data: &[u8]) {
    acc.has_manifest = true;
    let scan = &data[..data.len().min(MAX_MANIFEST_SCAN)];
    for m in manifest_ac().find_iter(scan) {
        let idx = m.pattern().as_usize() / 2;
        acc.perms |= MANIFEST_PERMS[idx].1;
    }
}

pub(super) fn inspect_dex(acc: &mut ApkAcc, data: &[u8]) {
    if data.len() < 112 || !data.starts_with(b"dex\n") {
        return;
    }
    acc.dex_count = acc.dex_count.saturating_add(1);
    if acc.dex_count > MAX_DEX_FILES {
        return;
    }
    let scan = &data[..data.len().min(MAX_DEX_SCAN)];
    for m in dex_ac().find_iter(scan) {
        acc.dex_apis |= DEX_APIS[m.pattern().as_usize()].1;
    }
}

pub(super) fn finish(c: &mut Collector, acc: &ApkAcc, depth: usize) {
    if !acc.has_manifest || acc.dex_count == 0 {
        return;
    }
    let p = acc.perms;
    let d = acc.dex_apis;
    let has_p = |bits: u32| p & bits != 0;
    let has_d = |bits: u32| d & bits != 0;
    let has_sms = has_p(P_READ_SMS | P_RECV_SMS | P_SEND_SMS) || (has_d(D_SMS_MGR) && has_d(D_SEND_TEXT));
    let has_high_risk_perm = has_p(P_ACCESSIBILITY | P_DEV_ADMIN | P_INSTALL_PKG | P_OVERLAY | P_READ_SMS | P_RECV_SMS | P_SEND_SMS | P_CALL_LOG);
    let has_persist_or_enum = has_p(P_BOOT | P_QUERY_PKGS);

    // 1. Dynamic encrypted DEX/APK dropper/packer
    if has_d(D_INMEM_DEX) && has_d(D_CIPHER) && (has_high_risk_perm || has_persist_or_enum || acc.embedded_code.is_some()) {
        c.add_at(
            Sig::ApkDynamicLoader,
            "APK combines InMemoryDexClassLoader + Cipher with high-risk permissions/assets",
            depth,
        );
    } else if has_d(D_DEX_LOADER) && has_d(D_CIPHER) && acc.embedded_code.is_some() && (has_high_risk_perm || has_persist_or_enum) {
        let asset = acc.embedded_code.as_deref().unwrap_or("asset");
        c.add_at(
            Sig::ApkDynamicLoader,
            &format!("APK combines DexClassLoader + Cipher + embedded code ({asset})"),
            depth,
        );
    }

    // 2. Android banking trojan / Accessibility / SMS / RAT spyware
    let a11y_abuse = (has_p(P_ACCESSIBILITY) || (has_d(D_ACCESSIBILITY) && has_d(D_GLOBAL_ACT)))
        && (has_sms || has_p(P_OVERLAY | P_INSTALL_PKG | P_DEV_ADMIN | P_CALL_LOG) || has_d(D_MEDIA_PROJ | D_DEV_ADMIN));
    let sms_stealer = has_sms
        && (has_p(P_BOOT | P_DEV_ADMIN | P_OVERLAY | P_CALL_LOG | P_INSTALL_PKG) || has_d(D_DEV_ADMIN))
        && has_d(D_NET | D_WEBHOOK | D_CIPHER);
    let screen_spy = has_d(D_MEDIA_PROJ)
        && has_p(P_RECORD_AUDIO)
        && (has_p(P_BOOT | P_QUERY_PKGS | P_OVERLAY | P_DEV_ADMIN))
        && has_d(D_NET | D_WEBHOOK | D_CIPHER);
    let admin_dropper = (has_p(P_DEV_ADMIN) || has_d(D_DEV_ADMIN))
        && has_p(P_INSTALL_PKG)
        && has_p(P_BOOT | P_QUERY_PKGS | P_OVERLAY)
        && has_d(D_CIPHER | D_NET);
    let root_implant = has_d(D_SU)
        && has_d(D_EXEC)
        && has_d(D_CIPHER)
        && (has_p(P_BOOT | P_INSTALL_PKG | P_QUERY_PKGS));

    if a11y_abuse {
        c.add_at(Sig::ApkSpywareRat, "APK combines Accessibility service with SMS/overlay/install/admin/screen capture", depth);
    } else if sms_stealer {
        c.add_at(Sig::ApkSpywareRat, "APK combines SMS access with persistence/overlay/admin and network/crypto", depth);
    } else if screen_spy {
        c.add_at(Sig::ApkSpywareRat, "APK combines MediaProjection + RECORD_AUDIO + persistence + network/crypto", depth);
    } else if admin_dropper {
        c.add_at(Sig::ApkSpywareRat, "APK combines DeviceAdmin + REQUEST_INSTALL_PACKAGES + persistence/overlay", depth);
    } else if root_implant {
        c.add_at(Sig::ApkSpywareRat, "APK combines /system/bin/su + command execution + Cipher + high-risk permissions", depth);
    }
}
