#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

fn test_db() -> &'static scour::db::Db {
    static DB: OnceLock<scour::db::Db> = OnceLock::new();
    DB.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("scour-fuzz-db-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let ndb = dir.join("seed.ndb");
        let ldb = dir.join("seed.ldb");
        let cdb = dir.join("seed.cdb");
        let yar = dir.join("seed.yar");
        let hsb = dir.join("seed.hsb");
        let ign = dir.join("seed.ign2");

        let _ = std::fs::write(
            &ndb,
            concat!(
                "Fuzz.Sig.Ndb:0:*:deadbeefcafebabe\n",
                "Fuzz.Sig.Wild:0:*:4d5a??00{2-8}50450000\n",
                "Fuzz.Sig.Fixed:1:0:7f454c460201\n",
                "Fuzz.Sig.Short:0:*:abcd\n",
            ),
        );
        let _ = std::fs::write(
            &ldb,
            concat!(
                "Fuzz.Sig.Ldb;Engine:81-255,Target:0;0&1;deadbeef;cafebabe\n",
                "Fuzz.Sig.Pcre;Engine:81-255,Target:0;0&1;706f7765727368656c6c;0/(?i)powershell\\s+-[eE]nc/i\n",
                "Fuzz.Sig.Wide;Engine:81-255,Target:0;0&1;530063006f0075007200;4d5a\n",
            ),
        );
        let _ = std::fs::write(
            &cdb,
            concat!(
                "Fuzz.Sig.Cdb:CL_TYPE_ZIP:*:.*\\.exe$:*:*:*:*:*\n",
                "Fuzz.Sig.CdbEnc:CL_TYPE_ZIP:*:.*:1:*:*:*:*\n",
            ),
        );
        let _ = std::fs::write(
            &yar,
            concat!(
                "rule Fuzz_Yara_Multi {\n",
                "  strings:\n",
                "    $a = \"CreateRemoteThread\" ascii wide nocase\n",
                "    $b = { 4D 5A [0-16] 50 45 00 00 }\n",
                "    $c = /cmd\\.exe\\s+\\/c\\s+[a-z0-9]{3,12}/i\n",
                "  condition:\n",
                "    ($a and $b) or $c\n",
                "}\n",
                "rule Fuzz_Yara_DocMacro {\n",
                "  strings:\n",
                "    $m1 = \"AutoOpen\" nocase fullword\n",
                "    $m2 = \"WScript.Shell\" nocase\n",
                "    $m3 = \"URLDownloadToFile\" nocase\n",
                "  condition:\n",
                "    2 of them\n",
                "}\n",
            ),
        );
        let _ = std::fs::write(
            &hsb,
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f:68:Fuzz.Eicar.Sha256\n",
        );
        let _ = std::fs::write(&ign, "Fuzz.Ignored.*\n");

        let out = dir.join("seed.scdb");
        scour::compile::compile(&[ndb, ldb, cdb, yar, hsb, ign], &out)
            .expect("compile fuzz seed db");
        scour::db::Db::open(&out).expect("open fuzz seed db")
    })
}

fuzz_target!(|data: &[u8]| {
    scour::fuzzing::fuzz_scanner(test_db(), data);
});
