//! File heuristics: named, weighted behaviour signals of a scanned file and of every object
//! unpacked from it, combined into one score per scanned (top-level) file. A file whose score
//! reaches [`THRESHOLD`] is reported as suspicious under the indicator name
//! `Suspicious.FAMILY.SIGNAL`: the family and the name of its strongest signal. The prefix is
//! scour's own; ClamAV's heuristic names start with `Heuristics.`.
//!
//! The signals read what the scan decodes anyway: VBA source (`ole2`, MS-OVBA), `.lnk` string
//! data (`containers`, MS-SHLLINK), PDF objects (`pdf`), archive member and mail attachment
//! names, OOXML parts and the BIFF8 workbook globals (MS-XLS), PE headers (PE/COFF
//! specification), HTML and script text.
//!
//! **Combining rule.** Every signal counts once per scanned file (the first occurrence is shown)
//! and the score is the sum of the weights of the distinct signals; the PE family adds at most
//! [`PE_CAP`] (header anomalies mean packing, not intent, so PE headers alone never reach the
//! threshold). Behaviours that matter only together (an auto-run macro that also starts a
//! process, a shortcut and an executable in one disk image) are combination signals evaluated
//! within one scope: a VBA project, a container, a script, a shortcut, a PDF.
//!
//! **Policy** (`off | report | alert`, default `report` for `scan` and `serve`): report lists the
//! finding and leaves the verdict alone; alert adds the name like a heuristic detection (when
//! nothing else matched, or always with all-match); off computes nothing. Weights and the
//! threshold were set on clean files only (see the README): the detection rate on real malware
//! is not measured.

use crate::db::{CONT_ISO, CONT_MAIL, CONT_OLE2};
use crate::filetype::Kind;
use crate::url::extract::Policy;
use anyhow::{bail, Result};

mod apk;
mod elf;
mod jar;
mod lnk;
mod macho;
mod names;
mod office;
pub mod pdf;
mod pe;
mod script;
mod unix;
mod vba;

/// Score at which a file is reported as suspicious.
pub const THRESHOLD: u32 = 10;
/// Most the PE header signals add to the score together.
pub const PE_CAP: u32 = THRESHOLD - 1;
/// Most the ELF structural packing signals add to the score together.
pub const ELF_CAP: u32 = THRESHOLD - 1;
/// Longest detail and object path shown (characters).
const MAX_DETAIL: usize = 120;
const MAX_OBJECT: usize = 240;
/// Deepest object tracked (the scan's recursion limit is far lower).
const MAX_DEPTH: usize = 64;

pub fn parse_policy(s: &str) -> Result<Policy> {
    Ok(match s.trim().to_ascii_lowercase().as_str() {
        "off" => Policy::Off,
        "report" => Policy::Report,
        "alert" => Policy::Alert,
        other => bail!("file heuristics {other:?}: use off, report or alert"),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Macro,
    Xlm,
    Dde,
    Lnk,
    Name,
    Container,
    Pe,
    Elf,
    MachO,
    Jar,
    Apk,
    Pdf,
    Script,
    Unix,
    Html,
}

impl Family {
    pub fn name(self) -> &'static str {
        match self {
            Family::Macro => "Macro",
            Family::Xlm => "Xlm",
            Family::Dde => "Dde",
            Family::Lnk => "Lnk",
            Family::Name => "Name",
            Family::Container => "Container",
            Family::Pe => "Pe",
            Family::Elf => "Elf",
            Family::MachO => "MachO",
            Family::Jar => "Jar",
            Family::Apk => "Apk",
            Family::Pdf => "Pdf",
            Family::Script => "Script",
            Family::Unix => "Unix",
            Family::Html => "Html",
        }
    }
}

/// Fixed properties of one signal.
#[derive(Clone, Copy, Debug)]
pub struct Def {
    /// Stable id (`vba-autorun-exec`).
    pub id: &'static str,
    pub family: Family,
    pub weight: u32,
    /// Last part of the indicator name (`AutoExecShell`).
    pub name: &'static str,
    /// One-line meaning.
    pub about: &'static str,
}

macro_rules! signals {
    ($($v:ident => $id:literal, $fam:ident, $w:literal, $name:literal, $about:literal;)*) => {
        /// One heuristic signal.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Sig { $($v),* }
        impl Sig {
            pub const ALL: &'static [Sig] = &[$(Sig::$v),*];
            pub fn def(self) -> Def {
                match self { $(Sig::$v => Def { id: $id, family: Family::$fam, weight: $w, name: $name, about: $about }),* }
            }
        }
    };
}

signals! {
    VbaAutoRun => "vba-autorun", Macro, 2, "AutoRun", "a macro procedure runs by itself when the document opens or closes (AutoOpen, Document_Open, Workbook_Open, Auto_Open, AutoClose, ..._Layout/_Painted ActiveX events)";
    VbaExec => "vba-exec", Macro, 4, "Exec", "a macro starts a process or script host (Shell, WScript.Shell, Shell.Application, ShellExecute, WMI Win32_Process, powershell, mshta, rundll32, ...)";
    VbaDownload => "vba-download", Macro, 3, "Download", "a macro downloads (URLDownloadToFile, XMLHTTP, WinHttp, InternetOpenUrl, Net.WebClient, ...)";
    VbaWriteFile => "vba-write-file", Macro, 2, "WriteFile", "a macro writes a binary file (ADODB.Stream, SaveToFile, Open ... For Binary, Put #)";
    VbaApi => "vba-api", Macro, 4, "WinApi", "a macro uses Windows API functions that run code in memory (VirtualAlloc, VirtualProtect, CreateThread, RtlMoveMemory, WriteProcessMemory, CallWindowProc, ...)";
    VbaCreateObject => "vba-createobject", Macro, 1, "CreateObject", "a macro creates or gets a COM object (CreateObject, GetObject; common in benign automation)";
    VbaChr => "vba-chr", Macro, 2, "ChrObfuscation", "the macros build strings from 20 or more Chr()/ChrW()/ChrB() calls";
    VbaLongLiteral => "vba-long-literal", Macro, 2, "EncodedLiteral", "a string literal (after joining concatenated pieces) holds 200 or more base64 or hex characters in a row";
    VbaObfuscation => "vba-obfuscation", Macro, 2, "Obfuscation", "a macro uses StrReverse or CallByName (strings or calls hidden from plain reading)";
    VbaAutoExec => "vba-autorun-exec", Macro, 6, "AutoExecShell", "combination: an auto-run procedure and a process start in the same VBA project";
    VbaAutoDownload => "vba-autorun-download", Macro, 6, "AutoExecDownload", "combination: an auto-run procedure and a download to a file (URLDownloadToFile, or a download plus a binary file write) in the same VBA project";
    VbaAutoApi => "vba-autorun-api", Macro, 6, "AutoExecWinApi", "combination: an auto-run procedure and in-memory code API functions in the same VBA project";
    VbaDownloadExec => "vba-download-exec", Macro, 4, "DownloadExec", "combination: a download and a process start in the same VBA project";
    XlmMacroSheet => "xlm-macro-sheet", Xlm, 3, "MacroSheet", "the workbook has an Excel 4.0 (XLM) macro sheet";
    XlmHidden => "xlm-hidden", Xlm, 3, "HiddenMacroSheet", "an XLM macro sheet is hidden";
    XlmVeryHidden => "xlm-very-hidden", Xlm, 5, "VeryHiddenMacroSheet", "an XLM macro sheet is very hidden (only a program can show it again)";
    XlmAutoOpen => "xlm-auto-open", Xlm, 4, "AutoOpen", "a defined name Auto_Open starts a macro sheet when the workbook opens";
    XlmExec => "xlm-exec", Xlm, 4, "Exec", "a macro sheet formula calls EXEC, CALL, REGISTER or FORMULA.FILL (OOXML text; BIFF8 EXEC/CALL/REGISTER tokens)";
    DdeAuto => "dde-auto", Dde, 8, "DdeAuto", "a Word DDEAUTO field asks to start another application when the document opens";
    DdeField => "dde-field", Dde, 4, "DdeField", "a Word DDE field (links to another application on update)";
    DdeCommand => "dde-command", Dde, 4, "DdeCommand", "the DDE field or formula names a command interpreter or script host";
    DdeFormula => "dde-formula", Dde, 6, "DdeFormula", "a spreadsheet or CSV cell is a DDE formula that starts a program (=cmd|'/c ...'!A1)";
    LnkInterpreter => "lnk-interpreter", Lnk, 4, "Interpreter", "the shortcut runs a command interpreter or script host (cmd, powershell, pwsh, wscript, cscript, mshta, conhost, forfiles)";
    LnkLolbin => "lnk-lolbin", Lnk, 4, "SystemBinaryProxy", "the shortcut runs a system binary often used to proxy execution or downloads (rundll32, regsvr32, msiexec, certutil, bitsadmin, wmic, curl, ...)";
    LnkEncoded => "lnk-encoded-args", Lnk, 6, "EncodedCommand", "the shortcut arguments carry an encoded command (-enc/-EncodedCommand with base64, FromBase64String)";
    LnkLongArgs => "lnk-long-args", Lnk, 3, "LongArguments", "the shortcut arguments are 260 or more characters long";
    LnkDownload => "lnk-download", Lnk, 6, "DownloadCradle", "the shortcut arguments contain a download (DownloadString, Invoke-WebRequest, Net.WebClient, Start-BitsTransfer, a URL, ...)";
    LnkDocDisguise => "lnk-doc-disguise", Lnk, 3, "DocumentDisguise", "the shortcut's icon or description poses as a document while it runs an interpreter or system binary";
    LnkPadding => "lnk-padding", Lnk, 5, "PaddedArguments", "the shortcut arguments start with or contain a long run of whitespace that hides them in the properties dialog";
    NameDoubleExt => "name-double-ext", Name, 6, "DoubleExtension", "a member or attachment name has a document or media extension followed by an executable or script extension (invoice.pdf.exe)";
    NameRtlo => "name-rtlo", Name, 8, "RightToLeftOverride", "a member or attachment name contains the right-to-left override character (U+202E) that reverses how the extension is shown";
    NameSpaces => "name-space-padding", Name, 5, "SpacePadding", "a member or attachment name hides an executable or script extension behind 5 or more blanks";
    MailExecutable => "mail-executable", Container, 6, "MailedExecutable", "a mail carries an executable or script, attached directly or as a member of an attached archive";
    MailPasswordArchive => "mail-password-archive", Container, 7, "PasswordProtectedArchive", "a mail carries an encrypted archive and its text gives a password next to a short token";
    ContainerLnkExe => "container-lnk-exe", Container, 5, "ShortcutWithExecutable", "a disk image or archive holds a shortcut together with an executable or DLL";
    ImageLnk => "image-lnk", Container, 3, "ShortcutInDiskImage", "a disk image (ISO 9660) holds a shortcut";
    ZipTamperedHeaders => "zip-tampered-headers", Container, 10, "ZipHeaderMismatch", "a ZIP entry's Central Directory filename disagrees with its Local File Header filename (evasion tampering)";
    PeEpOutside => "pe-ep-outside", Pe, 4, "EntryOutsideSections", "the PE entry point lies outside every section";
    PeEpLast => "pe-ep-last-section", Pe, 2, "EntryInLastSection", "the PE entry point lies in the last of several sections";
    PePacker => "pe-packer-section", Pe, 3, "PackerSection", "a PE section has the name of a known packer or protector (UPX0, .aspack, .MPRESS1, .themida, .vmp0, ...)";
    PeWx => "pe-wx-section", Pe, 3, "WritableCodeSection", "a PE section is both writable and executable";
    PePackedEntry => "pe-packed-entry", Pe, 4, "PackedEntry", "the section holding the entry point has very high entropy (7.2 bits per byte or more) and the import table is tiny";
    PeVirtualCode => "pe-virtual-code", Pe, 2, "VirtualCodeSection", "an executable PE section has no file data but 64 KiB or more of memory (filled at run time)";
    PdfOpenJs => "pdf-openaction-js", Pdf, 6, "OpenActionJavaScript", "the PDF open action runs JavaScript";
    PdfAaJs => "pdf-aa-js", Pdf, 2, "AdditionalActionJavaScript", "the PDF has additional actions (/AA) and JavaScript (common in forms)";
    PdfLaunch => "pdf-launch", Pdf, 5, "LaunchAction", "the PDF has a launch action that starts a program or opens a file";
    PdfLaunchCmd => "pdf-launch-command", Pdf, 6, "LaunchCommand", "the PDF launch action names a command interpreter, script host or executable";
    PdfJsEmbedded => "pdf-js-embedded-file", Pdf, 4, "JavaScriptWithEmbeddedFile", "the PDF has JavaScript together with an embedded file";
    ScriptExec => "script-exec", Script, 5, "ShellExec", "a script starts a process: a WScript.Shell, Shell.Application or ActiveX shell object with Run/Exec/ShellExecute, or PowerShell Invoke-Expression";
    ScriptDownload => "script-download", Script, 4, "Download", "a script downloads or writes binary data (XMLHTTP, WinHttp, ADODB.Stream, Net.WebClient, DownloadString, Invoke-WebRequest)";
    ScriptDownloadExec => "script-download-exec", Script, 4, "DownloadExec", "combination: a download and a process start in the same script";
    ScriptEvalExec => "script-eval-exec", Script, 3, "ObfuscatedExec", "combination: a script runs decoded text and starts a process";
    ScriptHta => "script-hta", Script, 2, "HtaApplication", "the file is an HTML application (HTA: runs with full user rights outside the browser)";
    ScriptEvalDecode => "script-eval-decode", Script, 4, "EvalDecode", "a script runs decoded text (eval or new Function over unescape, atob or fromCharCode) and has a literal of 2,000 or more characters";
    PsReflectiveLoad => "ps-reflective-load", Script, 10, "PowerShellReflectiveLoad", "a PowerShell script loads a .NET assembly or injects shellcode directly into memory";
    PsAmsiBypass => "ps-amsi-bypass", Script, 10, "PowerShellAmsiBypass", "a PowerShell script tampers with AMSI or disables Windows Defender protections";
    PsCompressedLoader => "ps-compressed-loader", Script, 10, "PowerShellCompressedLoader", "a PowerShell script base64-decodes and decompresses (GzipStream/DeflateStream) an embedded payload";
    PsObfuscatedCradle => "ps-obfuscated-cradle", Script, 10, "PowerShellObfuscatedCradle", "a PowerShell script combines obfuscation (-bxor, backtick escaping, encoded blob) with execution or download";
    WshObfuscatedExec => "wsh-obfuscated-exec", Script, 10, "WshObfuscatedExec", "a Windows Script Host (JScript/VBScript) script combines WScript/COM object creation with obfuscation or dynamic execution";
    VbsExecuteObf => "vbs-execute-obfuscated", Script, 10, "VbsObfuscatedExecute", "a VBScript passes obfuscated or reconstructed text to Execute/ExecuteGlobal";
    JsObfuscatedActiveX => "js-obfuscated-activex", Script, 10, "JsObfuscatedActiveX", "a JScript combines ActiveXObject with heavy character-code, hex-escape, or string-concat obfuscation";
    HtmlBlobDownload => "html-blob-download", Html, 3, "BlobDownload", "a page creates a Blob and saves it as a download from script (download attribute, msSaveOrOpenBlob)";
    HtmlLargeLiteral => "html-large-literal", Html, 2, "LargeEncodedLiteral", "a page holds 8,192 or more base64 characters or byte-array numbers in a row";
    HtmlSmuggling => "html-smuggling", Html, 6, "Smuggling", "combination: a large encoded literal is decoded into a Blob that the page downloads (HTML smuggling)";
    SvgScriptSmuggling => "svg-script-smuggling", Html, 10, "SvgScriptSmuggling", "an SVG embeds active script together with Blob/base64 smuggling or a foreignObject redirect";
    UnixShellDropper => "unix-shell-dropper", Unix, 7, "ShellDropper", "a Unix shell script downloads a payload, marks it executable (chmod +x/777), and executes it";
    UnixPipeShell => "unix-pipe-shell", Unix, 7, "PipeToShell", "a Unix script pipes curl/wget output directly into a shell interpreter";
    UnixRawIpUrl => "unix-raw-ip-url", Unix, 4, "RawIpDownload", "a Unix download command fetches directly from a public IPv4 address";
    UnixMultiArch => "unix-multi-arch-loop", Unix, 6, "MultiArchDropper", "a Unix download script targets 3 or more distinct CPU architectures (botnet dropper pattern)";
    UnixTempStaging => "unix-temp-staging", Unix, 3, "TempDirStaging", "a Unix downloader stages and runs payloads in /tmp, /var/tmp, /dev/shm or /var/run";
    UnixDropperPersist => "unix-dropper-persist", Unix, 4, "DropperPersistence", "a Unix downloader or miner combines persistence, competitor killing, or self-cleanup";
    UnixReverseShell => "unix-reverse-shell", Unix, 10, "ReverseShell", "a Unix script opens an interactive reverse shell (/dev/tcp, mkfifo+nc, nc -e, socat)";
    UnixEncodedExec => "unix-encoded-exec", Unix, 8, "EncodedShellExec", "a Unix script pipes base64-decoded data straight into a shell or eval";
    UnixMiner => "unix-cryptominer", Unix, 10, "CryptominerScript", "a Unix script downloads, configures or runs a cryptocurrency miner (xmrig/stratum)";
    PhpWebshell => "php-webshell", Unix, 10, "PhpWebshell", "a PHP script passes HTTP request input to code/command execution or evals an obfuscated payload";
    PyObfuscatedExec => "py-obfuscated-exec", Unix, 10, "PythonObfuscatedExec", "a Python script executes a large base64/zlib/marshal-decoded payload";
    PyReverseShell => "py-reverse-shell", Unix, 10, "PythonReverseShell", "a Python script connects a socket to os.dup2 and spawns an interactive shell";
    PyStealer => "py-credential-stealer", Unix, 10, "PythonStealer", "a Python script targets browser/credential stores and exfiltrates to a Discord or Telegram webhook";
    CloudImdsTheft => "cloud-imds-credential-theft", Unix, 10, "CloudMetadataTheft", "a script fetches cloud IAM/container credentials from AWS/GCP instance metadata endpoints";
    WebrootBackdoor => "webroot-prepend-backdoor", Unix, 10, "WebrootBackdoor", "a script installs PHP auto_prepend_file persistence paired with a reverse SSH/Dropbear tunnel";
    ElfSectionless => "elf-sectionless", Elf, 3, "Sectionless", "an ELF binary has no section header table (e_shnum == 0; common in packed binaries)";
    ElfRwxLoad => "elf-rwx-segment", Elf, 3, "WritableExecSegment", "an ELF PT_LOAD segment is simultaneously readable, writable and executable";
    ElfPackedStatic => "elf-packed-static", Elf, 4, "PackedStatic", "a static ELF binary has very high entropy (7.2+ bits/byte) and stripped/minimal segments";
    ElfBotkiller => "elf-proc-botkiller", Unix, 6, "ElfProcScanner", "an ELF binary inspects /proc/%d/{exe,maps,comm} alongside /proc/self/exe (botkiller pattern)";
    ElfCompetitorKiller => "elf-competitor-killer", Unix, 5, "ElfBotkiller", "an ELF binary scanning /proc names known rival botnets or miners (bashlite, brickerbot, cpuminer, ...)";
    ElfEmbeddedPersist => "elf-embedded-persistence", Unix, 7, "ElfPersistence", "an ELF binary embeds Linux persistence (crontab @reboot, rc.local, ld.so.preload, authorized_keys) with a downloader or self-updater";
    ElfKernelMasq => "elf-kernel-thread-spoof", Unix, 5, "ElfKernelMasquerade", "an ELF binary embeds fake kernel thread names ([watchdog/0], [kworker]) alongside /proc or persistence";
    ElfMiner => "elf-cryptominer", Unix, 10, "ElfCryptominer", "an ELF binary embeds Stratum mining pool URLs together with xmrig/randomx/cryptonight indicators";
    ElfMemfdExec => "elf-memfd-exec", Unix, 5, "ElfMemfdExec", "an ELF binary combines memfd_create + /proc/self/fd/ fileless execution with packing or a downloader";
    JarWebhookStealer => "jar-webhook-stealer", Jar, 10, "WebhookStealer", "a Java archive (.jar) contains a class referencing Discord/Telegram webhook exfiltration";
    JarMiner => "jar-cryptominer", Jar, 10, "Cryptominer", "a Java archive (.jar) contains cryptominer indicators (stratum/xmrig)";
    JarExecShell => "jar-exec-shell", Jar, 6, "ExecShell", "a Java archive (.jar) uses ProcessBuilder/Runtime.exec together with a system shell";
    JarEmbeddedExec => "jar-embedded-exec", Jar, 6, "EmbeddedExecutable", "a Java archive (.jar) bundles an executable or script and uses ProcessBuilder/Runtime.exec";
    JarNetExec => "jar-net-exec", Jar, 5, "NetworkExec", "a Java archive (.jar) combines ProcessBuilder/Runtime.exec with network access and shell/crypto/dynamic class loading";
    JarDropperRat => "jar-dropper-rat", Jar, 10, "DropperRat", "a single Java class combines temp-file staging, network access, process execution, and obfuscation/screen capture";
    ApkDynamicLoader => "apk-dynamic-loader", Apk, 10, "DynamicDexLoader", "an Android APK combines dynamic/in-memory DEX loading + crypto with high-risk permissions or embedded code assets";
    ApkSpywareRat => "apk-spyware-rat", Apk, 10, "SpywareRat", "an Android APK combines Accessibility/DeviceAdmin/SMS/MediaProjection abuse with persistence and exfiltration";
    MachoStealer => "macho-credential-stealer", MachO, 10, "CredentialStealer", "a Mach-O binary combines macOS Keychain/dscl access with exfiltration, osascript or launchctl persistence";
}

const _: () = assert!(Sig::ALL.len() <= 128);

/// One signal as found: what was seen and in which object.
#[derive(Clone, Debug)]
pub struct Hit {
    pub sig: Sig,
    pub detail: String,
    /// Object path inside the scanned file (member and attachment names, `[type]` for unnamed
    /// objects, joined by ` > `); empty for the file itself.
    pub object: String,
}

/// Heuristic result of one scanned file.
#[derive(Clone, Debug)]
pub struct Report {
    pub policy: Policy,
    pub score: u32,
    /// Distinct signals, strongest first.
    pub hits: Vec<Hit>,
}

impl Report {
    pub fn suspicious(&self) -> bool {
        self.score >= THRESHOLD
    }

    /// `Suspicious.FAMILY.SIGNAL` of the strongest signal, when the file is suspicious.
    pub fn name(&self) -> Option<String> {
        let h = self.hits.first().filter(|_| self.suspicious())?;
        let d = h.sig.def();
        Some(format!("Suspicious.{}.{}", d.family.name(), d.name))
    }

    /// `PATH: NAME SUSPICIOUS (score S >= T: id +W [object]: detail; ...)` for a suspicious file.
    pub fn text_line(&self, path: &str) -> Option<String> {
        let name = self.name()?;
        let sigs: Vec<String> = self.hits.iter().map(|h| {
            let d = h.sig.def();
            let obj = if h.object.is_empty() { String::new() } else { format!(" [{}]", h.object) };
            format!("{} +{}{obj}: {}", d.id, d.weight, h.detail)
        }).collect();
        Some(format!("{path}: {name} SUSPICIOUS (score {} >= {THRESHOLD}: {})", self.score, sigs.join("; ")))
    }

    /// Every signal with weight, meaning, detail and object (`scan --explain-heuristics`).
    pub fn explain_lines(&self, path: &str) -> Vec<String> {
        let mut v = vec![format!(
            "{path}: file heuristics score {} (threshold {THRESHOLD}, {}){}",
            self.score,
            self.policy.name(),
            self.name().map_or_else(String::new, |n| format!(": {n}"))
        )];
        for h in &self.hits {
            let d = h.sig.def();
            let obj = if h.object.is_empty() { "(file)" } else { h.object.as_str() };
            v.push(format!("  +{:<2} {:<22} {obj}: {}\n       {}", d.weight, d.id, h.detail, d.about));
        }
        if self.hits.iter().any(|h| h.sig.def().family == Family::Pe) {
            v.push(format!("  (the PE signals add at most {PE_CAP} together)"));
        }
        if self.hits.iter().any(|h| h.sig.def().family == Family::Elf) {
            v.push(format!("  (the ELF structural signals add at most {ELF_CAP} together)"));
        }
        v
    }

    pub fn json(&self) -> String {
        let q = crate::http::json_escape;
        let sigs: Vec<String> = self.hits.iter().map(|h| {
            let d = h.sig.def();
            format!("{{\"id\":\"{}\",\"family\":\"{}\",\"weight\":{},\"detail\":{},\"object\":{}}}", d.id, d.family.name(), d.weight, q(&h.detail), q(&h.object))
        }).collect();
        format!(
            "{{\"policy\":\"{}\",\"score\":{},\"threshold\":{THRESHOLD},\"suspicious\":{},\"name\":{},\"signals\":[{}]}}",
            self.policy.name(),
            self.score,
            self.suspicious(),
            self.name().map_or_else(|| "null".to_string(), |n| q(&n)),
            sigs.join(",")
        )
    }
}

/// Facts collected over the members of one object (VBA project, archive, mail, workbook).
#[derive(Default)]
struct Acc {
    vba: vba::Project,
    /// Archive or image: first shortcut and first executable or DLL member.
    lnk_member: Option<String>,
    exe_member: Option<String>,
    /// Archive: some member is encrypted.
    encrypted: bool,
    /// Mail: an attached archive is encrypted / the text gives a password.
    mail_encrypted: Option<String>,
    password: Option<String>,
    /// OOXML workbook parts.
    xl: office::Workbook,
    /// Java archive (.jar) facts.
    jar: jar::JarAcc,
    /// Android package (.apk) facts.
    apk: apk::ApkAcc,
}

struct Frame {
    kind: Kind,
    container: u32,
    name: Option<String>,
    /// The object is a shortcut (its extracted command text is not a script of its own).
    lnk: bool,
    acc: Option<Box<Acc>>,
}

/// Collects the signals of one scan; [`Collector::finish`] returns the report and resets it.
pub struct Collector {
    policy: Policy,
    /// The object being scanned and its ancestors (index = depth).
    frames: Vec<Frame>,
    /// Member name announced by a container walk for the next object at that depth.
    pending: Option<(usize, String)>,
    hits: Vec<Hit>,
    seen: u128,
}

impl Collector {
    pub fn new(policy: Policy) -> Self {
        Collector { policy, frames: Vec::new(), pending: None, hits: Vec::new(), seen: 0 }
    }

    pub fn policy(&self) -> Policy {
        self.policy
    }

    fn has(&self, sig: Sig) -> bool {
        self.seen & (1u128 << sig as u32) != 0
    }

    /// Record a signal once; `object` gives the object path (computed only for a new signal).
    fn add(&mut self, sig: Sig, detail: &str, object: impl FnOnce(&Self) -> String) {
        if self.has(sig) {
            return;
        }
        self.seen |= 1u128 << sig as u32;
        let object = object(self);
        self.hits.push(Hit { sig, detail: clip(detail, MAX_DETAIL), object: clip(&object, MAX_OBJECT) });
    }

    /// Record a signal of the object at `depth`.
    fn add_at(&mut self, sig: Sig, detail: &str, depth: usize) {
        self.add(sig, detail, |c| c.path(depth));
    }

    /// Object path of the frame at `depth` (empty for the scanned file).
    fn path(&self, depth: usize) -> String {
        let mut s = String::new();
        for f in self.frames.iter().take(depth + 1).skip(1) {
            if !s.is_empty() {
                s.push_str(" > ");
            }
            match &f.name {
                Some(n) => s.push_str(n),
                None => {
                    s.push('[');
                    s.push_str(kind_label(f.kind));
                    s.push(']');
                }
            }
        }
        s
    }

    fn acc(&mut self, depth: usize) -> Option<&mut Acc> {
        self.frames.get_mut(depth).map(|f| &mut **f.acc.get_or_insert_with(Box::default))
    }

    /// Close the frames at `depth` and deeper (their member facts are complete).
    fn pop_to(&mut self, depth: usize) {
        while self.frames.len() > depth {
            let idx = self.frames.len() - 1;
            self.close(idx);
            self.frames.pop();
        }
    }

    fn close(&mut self, idx: usize) {
        let Some(acc) = self.frames[idx].acc.take() else { return };
        vba::finish(self, &acc.vba, idx);
        office::finish_workbook(self, &acc.xl, idx);
        jar::finish(self, &acc.jar, idx);
        apk::finish(self, &acc.apk, idx);
        if let (Some(l), Some(e)) = (&acc.lnk_member, &acc.exe_member) {
            self.add_at(Sig::ContainerLnkExe, &format!("{l} + {e}"), idx);
        }
        let (kind, container) = (self.frames[idx].kind, self.frames[idx].container);
        if acc.encrypted && container == CONT_MAIL && idx > 0 {
            let name = self.frames[idx].name.clone().unwrap_or_else(|| "[archive]".into());
            if let Some(p) = self.acc(idx - 1) {
                p.mail_encrypted.get_or_insert(name);
            }
        }
        if kind == Kind::Mail
            && let (Some(a), Some(p)) = (&acc.mail_encrypted, &acc.password)
        {
            self.add_at(Sig::MailPasswordArchive, &format!("{a}; {p}"), idx);
        }
    }

    /// A container walk announces the name of its next member (scanned at `depth`).
    pub fn member(&mut self, depth: u32, name: &str, container: u32) {
        let d = depth as usize;
        if d == 0 || d > MAX_DEPTH {
            return;
        }
        self.pop_to(d);
        self.pending = Some((d, clip(name, 1024)));
        if container == CONT_OLE2 {
            return;
        }
        names::check(self, name, d);
        let exec = names::is_exec_name(name);
        let lnk = names::ext_is(name, "lnk");
        if exec && self.frames.get(d - 1).is_some_and(|p| p.container == CONT_MAIL) {
            self.add(Sig::MailExecutable, name, |c| member_path(c, d, name));
        }
        if container == CONT_ISO && lnk {
            self.add(Sig::ImageLnk, name, |c| member_path(c, d, name));
        }
        if let Some(a) = self.acc(d - 1) {
            if lnk {
                a.lnk_member.get_or_insert_with(|| clip(name, 80));
            } else if exec || names::ext_is(name, "dll") {
                a.exe_member.get_or_insert_with(|| clip(name, 80));
            }
            if container == crate::db::CONT_ZIP {
                jar::note_member(&mut a.jar, name);
                apk::note_member(&mut a.apk, name);
            }
        }
    }

    /// Every scanned object, before its signatures are matched.
    pub fn visit(&mut self, data: &[u8], kind: Kind, depth: u32, container: u32) {
        let d = depth as usize;
        if d > MAX_DEPTH {
            return;
        }
        self.pop_to(d);
        let name = match self.pending.take() {
            Some((pd, n)) if pd == d => Some(n),
            _ => None,
        };
        while self.frames.len() < d {
            self.frames.push(Frame { kind: Kind::Any, container: 0, name: None, lnk: false, acc: None });
        }
        self.frames.push(Frame { kind, container, name, lnk: false, acc: None });
        self.inspect(data, kind, d, container);
    }

    fn inspect(&mut self, data: &[u8], kind: Kind, d: usize, container: u32) {
        let (parent_kind, parent_container, parent_lnk) = match d.checked_sub(1).and_then(|p| self.frames.get(p)) {
            Some(p) => (Some(p.kind), p.container, p.lnk),
            None => (None, 0, false),
        };
        let name = self.frames[d].name.clone();
        let name = name.as_deref().unwrap_or("");
        if parent_kind == Some(Kind::Ole2) {
            if name.len() > 4 && name.as_bytes()[name.len() - 4..].eq_ignore_ascii_case(b".vba") {
                let module = &name[..name.len() - 4];
                if let Some(a) = self.acc(d - 1) {
                    vba::module(&mut a.vba, data, module);
                }
                return;
            }
            if name.eq_ignore_ascii_case("Workbook") || name.eq_ignore_ascii_case("Book") {
                office::biff(self, data, d);
                return;
            }
            if name.eq_ignore_ascii_case("WordDocument") {
                office::word_binary(self, data, d);
                return;
            }
        }
        if !name.is_empty() && office::ooxml_part(self, data, name, d) {
            return;
        }
        if d > 0 && container == crate::db::CONT_ZIP {
            if name == "AndroidManifest.xml" {
                if let Some(a) = self.acc(d - 1) {
                    apk::inspect_manifest(&mut a.apk, data);
                }
            } else if data.starts_with(b"dex\n") && name.ends_with(".dex") {
                if let Some(a) = self.acc(d - 1) {
                    apk::inspect_dex(&mut a.apk, data);
                }
            }
        }
        if d > 0 {
            let is_lnk = crate::containers::is_lnk(data);
            if is_lnk || kind == Kind::Pe {
                let label = if name.is_empty() { if is_lnk { "[lnk]" } else { "[pe]" } } else { name };
                let label = clip(label, 80);
                if container != CONT_OLE2 && container != CONT_MAIL && parent_container == CONT_MAIL {
                    self.add(Sig::MailExecutable, &label, |c| c.path(d));
                }
                if let Some(a) = self.acc(d - 1) {
                    if is_lnk {
                        a.lnk_member.get_or_insert(label);
                    } else {
                        a.exe_member.get_or_insert(label);
                    }
                }
            }
        }
        match kind {
            Kind::Pe => pe::inspect(self, data, d),
            Kind::Elf => elf::inspect(self, data, d),
            Kind::MachO => macho::inspect(self, data, d),
            Kind::Java if d > 0 && container == crate::db::CONT_ZIP => {
                if let Some(a) = self.acc(d - 1) {
                    jar::inspect_class(&mut a.jar, data);
                }
            }
            Kind::Mail => {
                for n in names::mail_attachments(data) {
                    names::check(self, &n, d + 1);
                    if names::is_exec_name(&n) {
                        self.add(Sig::MailExecutable, &n, |c| member_path(c, d + 1, &n));
                    }
                }
            }
            Kind::Text | Kind::Html => {
                if container == CONT_MAIL
                    && parent_kind == Some(Kind::Mail)
                    && let Some(p) = names::password_hint(data)
                    && let Some(a) = self.acc(d - 1)
                {
                    a.password.get_or_insert(p);
                }
                // a shortcut's command text is read by `lnk`; OLE2 streams are not scripts unless
                // named like one (an embedded package)
                let ole_stream = parent_kind == Some(Kind::Ole2) && !names::is_script_name(name);
                if !parent_lnk && !ole_stream {
                    script::inspect(self, data, d);
                    unix::inspect(self, data, d);
                }
            }
            _ => {}
        }
    }

    /// The archive scanned at `depth` has encrypted members.
    pub fn encrypted(&mut self, depth: u32) {
        if let Some(a) = self.acc(depth as usize) {
            a.encrypted = true;
        }
    }

    /// A ZIP entry whose Central Directory filename disagrees with its Local File Header filename.
    /// Flags high-risk parser-differential tampering when either side names an executable/script
    /// or uses path traversal.
    pub fn zip_name_mismatch(&mut self, depth: u32, cd_name: &str, lfh_name: &str) {
        let d = depth as usize;
        if d > MAX_DEPTH {
            return;
        }
        names::check(self, lfh_name, d + 1);
        let risky = names::is_exec_name(cd_name)
            || names::is_exec_name(lfh_name)
            || cd_name.contains("..")
            || lfh_name.contains("..");
        if risky {
            self.add_at(Sig::ZipTamperedHeaders, &format!("CD={cd_name} vs LFH={lfh_name}"), d);
        }
    }

    /// The shortcut scanned at `depth` (its string data as `containers` read it).
    pub fn lnk(&mut self, info: &crate::containers::LnkInfo, depth: u32) {
        let d = depth as usize;
        if let Some(f) = self.frames.get_mut(d) {
            f.lnk = true;
            lnk::inspect(self, info, d);
        }
    }

    /// The PDF scanned at `depth` (actions collected while `pdf` decoded it).
    pub fn pdf(&mut self, acts: &pdf::PdfActions, depth: u32) {
        let d = depth as usize;
        if d < self.frames.len() {
            pdf::inspect(self, acts, d);
        }
    }

    /// The report of the finished scan; the collector is ready for the next one.
    pub fn finish(&mut self) -> Report {
        self.pop_to(0);
        self.pending = None;
        self.seen = 0;
        let mut hits = std::mem::take(&mut self.hits);
        hits.sort_by_key(|h| std::cmp::Reverse(h.sig.def().weight));
        let (mut score, mut pe, mut elf) = (0u32, 0u32, 0u32);
        for h in &hits {
            let w = h.sig.def().weight;
            match h.sig.def().family {
                Family::Pe => pe += w,
                Family::Elf => elf += w,
                _ => score += w,
            }
        }
        score += pe.min(PE_CAP) + elf.min(ELF_CAP);
        Report { policy: self.policy, score, hits }
    }
}

/// Path of a member announced at `depth` (not scanned yet).
fn member_path(c: &Collector, depth: usize, name: &str) -> String {
    let p = c.path(depth - 1);
    if p.is_empty() { name.to_string() } else { format!("{p} > {name}") }
}

fn kind_label(kind: Kind) -> &'static str {
    match kind {
        Kind::Any => "data",
        Kind::Pe => "pe",
        Kind::Ole2 => "ole2",
        Kind::Html => "html",
        Kind::Mail => "mail",
        Kind::Graphics => "image",
        Kind::Elf => "elf",
        Kind::Text => "text",
        Kind::MachO => "macho",
        Kind::Pdf => "pdf",
        Kind::Flash => "flash",
        Kind::Java => "java",
    }
}

/// At most `max` characters, control characters shown as `?`.
fn clip(s: &str, max: usize) -> String {
    let mut out: String = s.chars().take(max).map(|c| if c.is_control() { '?' } else { c }).collect();
    if s.chars().nth(max).is_some() {
        out.push('…');
    }
    out
}

/// Lower-case ASCII copy of at most `max` bytes.
fn lower(b: &[u8], max: usize) -> Vec<u8> {
    b[..b.len().min(max)].to_ascii_lowercase()
}

/// Whether `needle` (lower case) occurs in `hay` (lower case) as a word: no identifier character
/// right before it, and none right after unless `prefix` (the needle may continue: `virtualalloc`
/// also finds `virtualallocex`). Returns the position of the first such occurrence.
fn find_word(hay: &[u8], needle: &str, prefix: bool) -> Option<usize> {
    let n = needle.as_bytes();
    let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    memchr::memmem::find_iter(hay, n).find(|&i| {
        let before_ok = !ident(n[0]) || i == 0 || !ident(hay[i - 1]);
        let after_ok = prefix || !ident(n[n.len() - 1]) || hay.get(i + n.len()).is_none_or(|&b| !ident(b));
        before_ok && after_ok
    })
}

/// The first `(needle, display)` entry found as a word in `hay`.
fn first_word(hay: &[u8], table: &[(&str, &'static str)], prefix: bool) -> Option<&'static str> {
    table.iter().find(|(n, _)| find_word(hay, n, prefix).is_some()).map(|(_, d)| *d)
}

/// Command interpreters, script hosts and system binaries that DDE fields, launch actions and
/// shortcuts name (lower case).
const COMMANDS: &[(&str, &str)] = &[
    ("cmd.exe", "cmd.exe"), ("cmd", "cmd"), ("powershell", "powershell"), ("pwsh", "pwsh"), ("mshta", "mshta"),
    ("wscript", "wscript"), ("cscript", "cscript"), ("rundll32", "rundll32"), ("regsvr32", "regsvr32"),
    ("certutil", "certutil"), ("bitsadmin", "bitsadmin"), ("msiexec", "msiexec"), ("conhost", "conhost"),
];

/// Fuzz entry: every heuristic parser on arbitrary bytes, as several object types.
pub fn fuzz(data: &[u8]) {
    let mut c = Collector::new(Policy::Report);
    c.visit(data, Kind::Ole2, 0, 0);
    for (name, kind) in [("Module1.vba", Kind::Text), ("Workbook", Kind::Any), ("WordDocument", Kind::Any)] {
        c.member(1, name, CONT_OLE2);
        c.visit(data, kind, 1, CONT_OLE2);
    }
    for name in ["xl/workbook.xml", "xl/_rels/workbook.xml.rels", "xl/macrosheets/sheet1.xml", "word/document.xml", "a.pdf.exe", "x\u{202E}fdp.exe"] {
        c.member(1, name, crate::db::CONT_ZIP);
        c.visit(data, Kind::Text, 1, crate::db::CONT_ZIP);
    }
    c.visit(data, Kind::Html, 1, CONT_MAIL);
    c.visit(data, Kind::Pe, 1, crate::db::CONT_ZIP);
    c.visit(data, Kind::Elf, 1, crate::db::CONT_ZIP);
    c.visit(data, Kind::MachO, 1, crate::db::CONT_ZIP);
    c.member(1, "Main.class", crate::db::CONT_ZIP);
    c.visit(data, Kind::Java, 1, crate::db::CONT_ZIP);
    c.member(1, "AndroidManifest.xml", crate::db::CONT_ZIP);
    c.visit(data, Kind::Any, 1, crate::db::CONT_ZIP);
    c.member(1, "classes.dex", crate::db::CONT_ZIP);
    c.visit(data, Kind::Any, 1, crate::db::CONT_ZIP);
    c.zip_name_mismatch(0, "invoice.pdf", "invoice.exe");
    c.visit(data, Kind::Mail, 1, crate::db::CONT_ZIP);
    c.lnk(&crate::containers::extract_lnk_info(data, 64 << 10), 1);
    c.pdf(&pdf::PdfActions::scan(data), 1);
    c.encrypted(1);
    let _ = c.finish().json();
}
