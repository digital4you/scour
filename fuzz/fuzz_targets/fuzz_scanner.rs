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
        let _ = std::fs::write(&ndb, "Fuzz.Sig.Ndb:0:*:deadbeefcafebabe\n");
        let _ = std::fs::write(&ldb, "Fuzz.Sig.Ldb;Engine:81-255,Target:0;0&1;deadbeef;cafebabe\n");
        let _ = std::fs::write(&cdb, "Fuzz.Sig.Cdb:CL_TYPE_ZIP:*:.*\\.exe$:*:*:*:*:*\n");
        let out = dir.join("seed.scdb");
        scour::compile::compile(&[ndb, ldb, cdb], &out).expect("compile fuzz seed db");
        scour::db::Db::open(&out).expect("open fuzz seed db")
    })
}

fuzz_target!(|data: &[u8]| {
    scour::fuzzing::fuzz_scanner(test_db(), data);
});
