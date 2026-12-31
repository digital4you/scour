//! Pure-Rust Android APK Manifest Structural Feature Extractor (`APK_STRUCT_DIM = 416`).
//!
//! Decodes `AndroidManifest.xml` (Android Binary XML / AXML UTF-16LE & UTF-8 string pools)
//! from inside APK ZIP archives and extracts the exact 166 Permissions + 250 Intents
//! (`416` binary indicators) matching the `MH-100K` Android malware dataset (101,975 APKs).

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use std::io::{Cursor, Read};
use std::sync::OnceLock;

pub const APK_STRUCT_DIM: usize = 416;
const MAX_MANIFEST_BYTES: u64 = 2 << 20;

/// Exact ordered 416 Android Permission (0..166) and Intent (166..416) token suffixes matching MH-100K.
pub const APK_STRUCT_TOKENS: [&str; APK_STRUCT_DIM] = [
    "WAKE_LOCK",
    "WRITE_EXTERNAL_STORAGE",
    "ACCESS_NETWORK_STATE",
    "WRITE_SETTINGS",
    "INTERNET",
    "ACCESS_WIFI_STATE",
    "ACCESS_FINE_LOCATION",
    "ACCESS_COARSE_LOCATION",
    "GET_ACCOUNTS",
    "RECEIVE_BOOT_COMPLETED",
    "VIBRATE",
    "READ_CALENDAR",
    "WRITE_CALENDAR",
    "READ_PHONE_STATE",
    "CHANGE_WIFI_STATE",
    "CHANGE_CONFIGURATION",
    "MOUNT_UNMOUNT_FILESYSTEMS",
    "WRITE_CONTACTS",
    "SYSTEM_ALERT_WINDOW",
    "CAMERA",
    "READ_EXTERNAL_STORAGE",
    "READ_CONTACTS",
    "READ_SMS",
    "GET_TASKS",
    "RECORD_AUDIO",
    "CALL_PHONE",
    "ACCESS_LOCATION_EXTRA_COMMANDS",
    "READ_LOGS",
    "MODIFY_AUDIO_SETTINGS",
    "REQUEST_INSTALL_PACKAGES",
    "BLUETOOTH",
    "SET_WALLPAPER",
    "FOREGROUND_SERVICE",
    "CHANGE_NETWORK_STATE",
    "BROADCAST_STICKY",
    "CLEAR_APP_CACHE",
    "BLUETOOTH_ADMIN",
    "REORDER_TASKS",
    "PACKAGE_USAGE_STATS",
    "INSTALL_SHORTCUT",
    "KILL_BACKGROUND_PROCESSES",
    "USE_FINGERPRINT",
    "UNINSTALL_SHORTCUT",
    "USE_BIOMETRIC",
    "ACCOUNT_MANAGER",
    "BATTERY_STATS",
    "SEND_SMS",
    "RECEIVE_SMS",
    "RESTART_PACKAGES",
    "SET_ALARM",
    "GET_PACKAGE_SIZE",
    "REQUEST_DELETE_PACKAGES",
    "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
    "DISABLE_KEYGUARD",
    "NFC",
    "CAPTURE_AUDIO_OUTPUT",
    "ACTIVITY_RECOGNITION",
    "CHANGE_WIFI_MULTICAST_STATE",
    "DIAGNOSTIC",
    "WRITE_SECURE_SETTINGS",
    "PROCESS_OUTGOING_CALLS",
    "SET_WALLPAPER_HINTS",
    "BIND_NOTIFICATION_LISTENER_SERVICE",
    "ACCESS_NOTIFICATION_POLICY",
    "BIND_REMOTEVIEWS",
    "MODIFY_PHONE_STATE",
    "UPDATE_DEVICE_STATS",
    "BLUETOOTH_PRIVILEGED",
    "WRITE_SYNC_SETTINGS",
    "SET_DEBUG_APP",
    "STATUS_BAR",
    "EXPAND_STATUS_BAR",
    "MANAGE_DOCUMENTS",
    "ACCESS_BACKGROUND_LOCATION",
    "INSTALL_PACKAGES",
    "READ_SYNC_SETTINGS",
    "ACCESS_CHECKIN_PROPERTIES",
    "RECEIVE_WAP_PUSH",
    "RECEIVE_MMS",
    "READ_CALL_LOG",
    "USE_FULL_SCREEN_INTENT",
    "DELETE_CACHE_FILES",
    "WRITE_APN_SETTINGS",
    "MEDIA_CONTENT_CONTROL",
    "SET_TIME",
    "SET_TIME_ZONE",
    "ANSWER_PHONE_CALLS",
    "DELETE_PACKAGES",
    "WRITE_CALL_LOG",
    "ADD_VOICEMAIL",
    "PERSISTENT_ACTIVITY",
    "READ_SYNC_STATS",
    "TRANSMIT_IR",
    "USE_SIP",
    "BODY_SENSORS",
    "BIND_APPWIDGET",
    "MOUNT_FORMAT_FILESYSTEMS",
    "BROADCAST_SMS",
    "BIND_ACCESSIBILITY_SERVICE",
    "OVERRIDE_WIFI_CONFIG",
    "BROADCAST_WAP_PUSH",
    "LOCATION_HARDWARE",
    "CONTROL_LOCATION_UPDATES",
    "CALL_PRIVILEGED",
    "READ_MEDIA_VIDEO",
    "READ_MEDIA_AUDIO",
    "READ_MEDIA_IMAGES",
    "MANAGE_OWN_CALLS",
    "GET_ACCOUNTS_PRIVILEGED",
    "READ_PHONE_NUMBERS",
    "BROADCAST_PACKAGE_REMOVED",
    "WRITE_GSERVICES",
    "CHANGE_COMPONENT_ENABLED_STATE",
    "QUERY_ALL_PACKAGES",
    "SET_PREFERRED_APPLICATIONS",
    "BIND_NFC_SERVICE",
    "ACCESS_MEDIA_LOCATION",
    "SET_PROCESS_LIMIT",
    "REBOOT",
    "FACTORY_TEST",
    "REQUEST_COMPANION_RUN_IN_BACKGROUND",
    "REQUEST_COMPANION_USE_DATA_IN_BACKGROUND",
    "BIND_PRINT_SERVICE",
    "BIND_VOICE_INTERACTION",
    "MASTER_CLEAR",
    "INSTALL_LOCATION_PROVIDER",
    "SET_ANIMATION_SCALE",
    "SIGNAL_PERSISTENT_PROCESSES",
    "BIND_DEVICE_ADMIN",
    "BIND_INPUT_METHOD",
    "BIND_WALLPAPER",
    "BIND_TEXT_SERVICE",
    "GLOBAL_SEARCH",
    "SET_ALWAYS_FINISH",
    "SEND_RESPOND_VIA_MESSAGE",
    "BIND_VPN_SERVICE",
    "READ_INPUT_STATE",
    "DUMP",
    "BIND_CARRIER_MESSAGING_SERVICE",
    "CONFIGURE_WIFI_DISPLAY",
    "NFC_TRANSACTION_EVENT",
    "INSTANT_APP_FOREGROUND_SERVICE",
    "BIND_MIDI_DEVICE_SERVICE",
    "BIND_CHOOSER_TARGET_SERVICE",
    "BIND_QUICK_SETTINGS_TILE",
    "BIND_SCREENING_SERVICE",
    "ACCEPT_HANDOVER",
    "READ_VOICEMAIL",
    "WRITE_VOICEMAIL",
    "BIND_TELECOM_CONNECTION_SERVICE",
    "BIND_INCALL_SERVICE",
    "REQUEST_PASSWORD_COMPLEXITY",
    "CALL_COMPANION_APP",
    "MANAGE_EXTERNAL_STORAGE",
    "BIND_DREAM_SERVICE",
    "BIND_TV_INPUT",
    "BIND_CARRIER_SERVICES",
    "BIND_CONDITION_PROVIDER_SERVICE",
    "BLUETOOTH_CONNECT",
    "SCHEDULE_EXACT_ALARM",
    "BLUETOOTH_SCAN",
    "READ_PRECISE_PHONE_STATE",
    "BLUETOOTH_ADVERTISE",
    "HIGH_SAMPLING_RATE_SENSORS",
    "BIND_AUTOFILL_SERVICE",
    "BIND_CARRIER_MESSAGING_CLIENT_SERVICE",
    "AUDIO_BECOMING_NOISY",
    "BOOT_COMPLETED",
    "PACKAGE_REPLACED",
    "CONNECTIVITY_CHANGE",
    "WIFI_STATE_CHANGED",
    "LOCKED_BOOT_COMPLETED",
    "MY_PACKAGE_REPLACED",
    "ACTION_POWER_CONNECTED",
    "ACTION_POWER_DISCONNECTED",
    "BATTERY_OKAY",
    "BATTERY_LOW",
    "DEVICE_STORAGE_LOW",
    "DEVICE_STORAGE_OK",
    "TIME_SET",
    "TIMEZONE_CHANGED",
    "PHONE_STATE",
    "PROVIDERS_CHANGED",
    "SCREEN_ON",
    "USER_PRESENT",
    "PACKAGE_ADDED",
    "PACKAGE_REMOVED",
    "RINGER_MODE_CHANGED",
    "STATE_CHANGE",
    "MEDIA_MOUNTED",
    "PACKAGE_DATA_CLEARED",
    "DATE_CHANGED",
    "SCREEN_OFF",
    "HEADSET_PLUG",
    "STATE_CHANGED",
    "USB_DEVICE_ATTACHED",
    "OPEN",
    "REPORT",
    "MESSAGE_RECEIVED",
    "PACKAGE_INSTALL",
    "REBOOT",
    "CARRIER_CONFIG_CHANGED",
    "NEXT_ALARM_CLOCK_CHANGED",
    "ACL_CONNECTED",
    "ACL_DISCONNECTED",
    "USB_ACCESSORY_DETACHED",
    "PACKAGE_FULLY_REMOVED",
    "MEDIA_UNMOUNTED",
    "MEDIA_REMOVED",
    "MEDIA_CHECKING",
    "MEDIA_EJECT",
    "ACTION_TIME_TICK",
    "ACTION_SHUTDOWN",
    "NEW_OUTGOING_CALL",
    "CALL",
    "PACKAGE_CHANGED",
    "USER_INITIALIZE",
    "LOCALE_CHANGED",
    "DEVICE_ADMIN_ENABLED",
    "DEVICE_ADMIN_DISABLED",
    "AIRPLANE_MODE",
    "TIME_TICK",
    "ACTION_BOOT_COMPLETED",
    "PACKAGE_RESTARTED",
    "BATTERY_CHANGED",
    "ACTION_CLOSE_SYSTEM_DIALOGS",
    "ACTION_USER_PRESENT",
    "INIT",
    "DEVICE_IDLE_MODE_CHANGED",
    "RETRY",
    "CONTENT_CHANGED",
    "MEDIA_SHARED",
    "ACTION_PICK",
    "ACTION_HEADSET_PLUG",
    "LAUNCH",
    "CONNECTION_CHANGE",
    "ANY_DATA_STATE",
    "ACTION_SCREEN_ON",
    "ACTION_SCREEN_OFF",
    "RSSI_CHANGED",
    "WALLPAPER_CHANGED",
    "SECRET_CODE",
    "USER_UNLOCKED",
    "EXTERNAL_APPLICATIONS_AVAILABLE",
    "EXTERNAL_APPLICATIONS_UNAVAILABLE",
    "INPUT_METHOD_CHANGED",
    "CONNECTION_STATE_CHANGED",
    "ACL_DISCONNECT_REQUESTED",
    "ACTION_TRIGGER_IDLE",
    "MEDIA_BAD_REMOVAL",
    "USB_STATE",
    "PACKAGE_FIRST_LAUNCH",
    "PACKAGE_VERIFIED",
    "SYNC_ALARM",
    "PACKAGE_NEEDS_VERIFICATION",
    "ACTION_BATTERY_OKAY",
    "ACTION_MY_PACKAGE_REPLACED",
    "USB_DEVICE_DETACHED",
    "RESULT",
    "PROXY_CHANGE",
    "ACTION_DEFAULT",
    "PICK_WIFI_NETWORK",
    "APPWIDGET_ENABLED",
    "APPWIDGET_DISABLED",
    "APPWIDGET_DELETED",
    "DISMISS_NOTIFICATION",
    "APPWIDGET_HOST_RESTORED",
    "UUID",
    "UID_REMOVED",
    "ACTION_MAIN",
    "SCAN_RESULTS",
    "WIFI_AP_STATE_CHANGED",
    "LOGIN_ACCOUNTS_CHANGED",
    "PRE_BOOT_COMPLETED",
    "ACTION_EDIT",
    "ACTION_UNSOL_RESPONSE_OEM_HOOK_RAW",
    "SIP_SERVICE_UP",
    "ACTION_BATTERY_LOW",
    "MEDIA_UNMOUNTABLE",
    "QUERY_PACKAGE_RESTART",
    "CONNECTION_STATE_CHANGE",
    "TIMEOUT",
    "CALL_PRIVILEGED",
    "CATEGORY_APP_MUSIC",
    "USB_ACCESSORY_ATTACHED",
    "DEVICE_ADMIN_DISABLE_REQUESTED",
    "ADVANCED_SETTINGS",
    "ACTION_BATTERY_CHANGED",
    "MESSAGE_SENT",
    "MMS_DOWNLOADED",
    "ACTION_PASSWORD_FAILED",
    "ACTION_PASSWORD_SUCCEEDED",
    "PAIRING_REQUEST",
    "ACTION_TIMEZONE_CHANGED",
    "APPWIDGET_UPDATE_OPTIONS",
    "CONNECTIVITY_CHANGE_IMMEDIATE",
    "ACTION_DATE_CHANGED",
    "POWER_SAVE_MODE_CHANGED",
    "ADAPTER_STATE_CHANGED",
    "ACTION_EXTERNAL_APPLICATIONS_AVAILABLE",
    "ACCOUNT_REMOVED",
    "NOTIFICATION_CHANNEL_BLOCK_STATE_CHANGED",
    "NOTIFICATION_CHANNEL_GROUP_BLOCK_STATE_CHANGED",
    "APP_BLOCK_STATE_CHANGED",
    "CONFIGURED_NETWORKS_CHANGE",
    "SESSION_COMMITTED",
    "ACTION_LOCALE_CHANGED",
    "CLEAR",
    "CONFIGURATION_CHANGED",
    "VOLUME_CHANGED_ACTION",
    "ACTION_PACKAGE_ADDED",
    "SCO_AUDIO_STATE_CHANGED",
    "ACTION_SCO_AUDIO_STATE_UPDATED",
    "DOCK_EVENT",
    "MODE_CHANGED",
    "CAPTIVE_PORTAL",
    "TETHER_STATE_CHANGED",
    "BOND_STATE_CHANGED",
    "VOLUME_STATE_CHANGED",
    "START_SCAN",
    "AUDIO_STATE_CHANGED",
    "ACTION_AIRPLANE_MODE_CHANGED",
    "CATEGORY_SELECTED_ALTERNATIVE",
    "DEFAULT_DIALER_CHANGED",
    "BACKGROUND_DATA_SETTING_CHANGED",
    "VIBRATE_SETTING_CHANGED",
    "CATEGORY_BROWSABLE",
    "ACTION_PACKAGE_REPLACED",
    "AID_SELECTED",
    "TRACK_EVENT",
    "DEVICE_OWNER_CHANGED",
    "SYNC_CONN_STATUS_CHANGED",
    "DEVICE_STORAGE_FULL",
    "DEVICE_STORAGE_NOT_FULL",
    "MEDIA_NOFS",
    "ACTION_LOCKED_BOOT_COMPLETED",
    "ACTION_DOCK_EVENT",
    "ACTION_CAMERA_BUTTON",
    "ACTION_CONFIGURATION_CHANGED",
    "ACTION_NEW_OUTGOING_CALL",
    "ACTION_REBOOT",
    "DEFAULT_SMS_SUBSCRIPTION_CHANGED",
    "GET_RESTRICTION_ENTRIES",
    "DREAMING_STOPPED",
    "ACTION_PACKAGE_REMOVED",
    "PREVIEW_PROGRAM_ADDED_TO_WATCH_NEXT",
    "PREVIEW_PROGRAM_BROWSABLE_DISABLED",
    "ACTION_TIME_CHANGED",
    "APPWIDGET_RESTORED",
    "ACTION_PASSWORD_CHANGED",
    "ACTION_PASSWORD_EXPIRING",
    "VENDOR_SPECIFIC_HEADSET_EVENT",
    "PLAYING_STATE_CHANGED",
    "ACTION_MEDIA_BUTTON",
    "RF_FIELD_ON_DETECTED",
    "RF_FIELD_OFF_DETECTED",
    "ACTION_SEND",
    "ACTION_ATTACH_DATA",
    "APPLICATION_RESTRICTIONS_CHANGED",
    "ALARM_WAKEUP",
    "SCAN_MODE_CHANGED",
    "ACTION_MEDIA_EJECT",
    "FOUND",
    "ACTION_PACKAGE_RESTARTED",
    "ACTION_RUN",
    "ACTION_VIEW",
    "ACTION_DELETE",
    "ANR",
    "LIST",
    "USER_BACKGROUND",
    "USER_FOREGROUND",
    "DREAMING_STARTED",
    "JOB_DEADLINE_EXPIRED",
    "JOB_DELAY_EXPIRED",
    "DISCOVERY_STARTED",
    "NAME_CHANGED",
    "PAIRING_CANCEL",
    "PEERS_CHANGED",
    "THIS_DEVICE_CHANGED",
    "REQUEST_PERMISSION",
    "USER_ADDED",
    "USER_REMOVED",
    "PHONE_ACCOUNT_REGISTERED",
    "PHONE_ACCOUNT_UNREGISTERED",
    "ACTION_MEDIA_MOUNTED",
    "SPEAKERPHONE_STATE_CHANGED",
    "DISCHARGING",
    "ACTION_CREATE_SHORTCUT",
    "ACTION_PACKAGE_FULLY_REMOVED",
    "APPLICATION_DELEGATION_SCOPES_CHANGED",
    "DEFAULT_SMS_PACKAGE_CHANGED",
    "ACTION_MEDIA_SCANNER_STARTED",
    "ACTION_MEDIA_SCANNER_FINISHED",
    "ACTION_MEDIA_BAD_REMOVAL",
    "FLAG_ACTIVITY_NEW_TASK",
    "ACTION_MEDIA_REMOVED",
    "USB_PORT_CHANGED",
    "DISCOVERY_FINISHED",
    "ENTER_CAR_MODE",
    "EXIT_CAR_MODE",
    "ACTION_SYNC",
    "ACTION_CHOOSE",
    "ALIAS_CHANGED",
    "ACTION_DEFAULT_DATA_SUBSCRIPTION_CHANGED",
    "ACTION_DEFAULT_VOICE_SUBSCRIPTION_CHANGED",
    "CLEAR_DNS_CACHE",
    "STORAGE_CHANGED",
    "TRUST_STORE_CHANGED",
    "KEYCHAIN_CHANGED",
    "ACTION_USER_INITIALIZE",
    "ACTION_PACKAGE_DATA_CLEARED",
    "ACTION_MEDIA_CHECKING",
    "ACTION_MEDIA_UNMOUNTED",
    "ACTION_MEDIA_UNMOUNTABLE",
    "USER_INFO_CHANGED",
    "PRECISE_CALL_STATE"
];

fn apk_matcher() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .match_kind(MatchKind::Standard)
            .build(APK_STRUCT_TOKENS)
            .expect("apk struct AC")
    })
}

/// Extract ASCII/UTF-8 text strings from an Android Binary XML (`AXML`, magic `0x00080003`)
/// string pool (supporting both UTF-16LE and UTF-8 AXML encodings). Falls back cleanly to
/// ASCII/UTF-16LE scanning if the manifest is already plain XML or partially malformed.
fn decode_axml_strings(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len().min(65536));
    if raw.len() >= 36 && u16::from_le_bytes([raw[0], raw[1]]) == 0x0003 {
        let off = 8usize;
        if off + 28 <= raw.len() && u16::from_le_bytes([raw[off], raw[off + 1]]) == 0x0001 {
            let chunk_size = u32::from_le_bytes([raw[off + 4], raw[off + 5], raw[off + 6], raw[off + 7]]) as usize;
            let string_count = u32::from_le_bytes([raw[off + 8], raw[off + 9], raw[off + 10], raw[off + 11]]) as usize;
            let flags = u32::from_le_bytes([raw[off + 16], raw[off + 17], raw[off + 18], raw[off + 19]]);
            let strings_start = u32::from_le_bytes([raw[off + 20], raw[off + 21], raw[off + 22], raw[off + 23]]) as usize;
            let is_utf8 = (flags & (1 << 8)) != 0;
            let chunk_end = off.saturating_add(chunk_size).min(raw.len());
            let pool_base = off.saturating_add(strings_start);
            let offsets_base = off + 28;
            let n = string_count.min(16384);
            if pool_base < chunk_end && offsets_base + n * 4 <= chunk_end {
                for i in 0..n {
                    let o_off = offsets_base + i * 4;
                    let rel = u32::from_le_bytes([raw[o_off], raw[o_off + 1], raw[o_off + 2], raw[o_off + 3]]) as usize;
                    let mut p = pool_base.saturating_add(rel);
                    if p + 2 > chunk_end {
                        continue;
                    }
                    if is_utf8 {
                        let b0 = raw[p] as usize;
                        p += if (b0 & 0x80) != 0 { 2 } else { 1 };
                        if p >= chunk_end {
                            continue;
                        }
                        let mut byte_len = raw[p] as usize;
                        if (byte_len & 0x80) != 0 && p + 1 < chunk_end {
                            byte_len = ((byte_len & 0x7f) << 8) | (raw[p + 1] as usize);
                            p += 2;
                        } else {
                            p += 1;
                        }
                        let end = p.saturating_add(byte_len).min(chunk_end);
                        if end > p {
                            out.push_str(&String::from_utf8_lossy(&raw[p..end]));
                            out.push('\n');
                        }
                    } else {
                        let mut char_len = u16::from_le_bytes([raw[p], raw[p + 1]]) as usize;
                        p += 2;
                        if (char_len & 0x8000) != 0 && p + 2 <= chunk_end {
                            let lo = u16::from_le_bytes([raw[p], raw[p + 1]]) as usize;
                            char_len = ((char_len & 0x7fff) << 16) | lo;
                            p += 2;
                        }
                        let byte_len = char_len.saturating_mul(2).min(chunk_end.saturating_sub(p)).min(4096);
                        let mut units = Vec::with_capacity(byte_len / 2);
                        for ch in raw[p..p + byte_len].as_chunks::<2>().0 {
                            units.push(u16::from_le_bytes([ch[0], ch[1]]));
                        }
                        out.push_str(&String::from_utf16_lossy(&units));
                        out.push('\n');
                    }
                }
                if !out.is_empty() {
                    return out;
                }
            }
        }
    }
    for &b in raw {
        if b.is_ascii_graphic() || b == b' ' || b == b'\n' {
            out.push(b as char);
        } else if b != 0 {
            out.push(' ');
        }
    }
    out
}

/// Extract the 416-dim MH-100K Android Manifest structural vector from raw APK bytes.
/// Returns `None` if `data` is not a valid ZIP containing `AndroidManifest.xml`.
pub fn extract_apk_struct_features(data: &[u8]) -> Option<[f32; APK_STRUCT_DIM]> {
    if data.len() < 32 || !data.starts_with(b"PK") {
        return None;
    }
    let mut archive = zip::ZipArchive::new(Cursor::new(data)).ok()?;
    let entry = archive.by_name("AndroidManifest.xml").ok()?;
    let cap = entry.size().min(MAX_MANIFEST_BYTES) as usize;
    let mut raw = Vec::with_capacity(cap.min(262_144));
    entry.take(MAX_MANIFEST_BYTES).read_to_end(&mut raw).ok()?;
    if raw.is_empty() {
        return None;
    }

    let text = decode_axml_strings(&raw);
    let bytes = text.as_bytes();
    let ac = apk_matcher();
    let mut feats = [0.0f32; APK_STRUCT_DIM];
    for mat in ac.find_overlapping_iter(bytes) {
        let prev = mat.start().checked_sub(1).and_then(|k| bytes.get(k)).copied().unwrap_or(b'.');
        let next = bytes.get(mat.end()).copied().unwrap_or(b'\n');
        let left_ok = !prev.is_ascii_alphanumeric() && prev != b'_';
        let right_ok = !next.is_ascii_alphanumeric() && next != b'_';
        if left_ok && right_ok {
            feats[mat.pattern().as_usize()] = 1.0;
        }
    }
    Some(feats)
}
