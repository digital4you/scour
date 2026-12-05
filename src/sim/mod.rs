//! File similarity hashes: PE import hash (as ClamAV), TLSH and ssdeep, shown by `scour hash`
//! and optionally by scans, and matched against a separate compiled list of known-bad values
//! (`scour sim-compile`, [`db`]): import hash exact, TLSH by distance, ssdeep by score.
//!
//! A match is evidence that the file is related to a listed sample, not proof of malice: it is
//! reported as `Sim.Imphash.LABEL`, `Sim.Tlsh.LABEL` or `Sim.Ssdeep.LABEL` and changes the
//! verdict only with the `alert` policy.

pub mod build;
pub mod db;
pub mod imphash;
pub mod rates;
pub mod ssdeep;
pub mod tlsh;

use crate::url::extract::Policy;
use anyhow::{bail, Result};
use std::path::Path;

/// What `scour hash` and the scan option show for a file.
#[derive(Clone, Debug)]
pub struct Hashes {
    pub size: u64,
    pub sha256: [u8; 32],
    pub md5: [u8; 16],
    pub imphash: Option<imphash::ImpHash>,
    pub tlsh: Option<tlsh::Tlsh>,
    pub ssdeep: Option<ssdeep::Digest>,
}

impl Hashes {
    pub fn compute(data: &[u8]) -> Hashes {
        Hashes::compute_with(data, None)
    }

    /// Like [`Hashes::compute`], taking the similarity hashes a similarity check already
    /// computed for the same scanned file instead of hashing the data again.
    pub fn compute_with(data: &[u8], done: Option<&SimReport>) -> Hashes {
        use sha2::Digest as _;
        let top = done.map(|r| &r.top);
        Hashes {
            size: data.len() as u64,
            sha256: sha2::Sha256::digest(data).into(),
            md5: md5::Md5::digest(data).into(),
            imphash: top.and_then(|t| t.imphash).unwrap_or_else(|| imphash::imphash(data)),
            tlsh: top.and_then(|t| t.tlsh).unwrap_or_else(|| tlsh::hash(data)),
            ssdeep: Some(top.and_then(|t| t.ssdeep.clone()).unwrap_or_else(|| ssdeep::hash(data))),
        }
    }

    /// `"hashes"` JSON object (absent values are `null`).
    pub fn json(&self) -> String {
        let q = crate::http::json_escape;
        let imp = self.imphash.map_or_else(|| "null".to_string(), |h| format!("{{\"md5\":\"{}\",\"size\":{}}}", h.hex(), h.size));
        format!(
            "{{\"size\":{},\"sha256\":\"{}\",\"md5\":\"{}\",\"imphash\":{imp},\"tlsh\":{},\"ssdeep\":{}}}",
            self.size,
            crate::cvd::hex(&self.sha256),
            crate::cvd::hex(&self.md5),
            self.tlsh.map_or_else(|| "null".to_string(), |t| format!("\"{}\"", t.to_hex())),
            self.ssdeep.as_ref().map_or_else(|| "null".to_string(), |s| q(&s.to_string())),
        )
    }

    /// `name value` pairs for text output (`-` for absent values).
    pub fn fields(&self) -> [(&'static str, String); 5] {
        [
            ("sha256", crate::cvd::hex(&self.sha256)),
            ("md5", crate::cvd::hex(&self.md5)),
            ("imphash", self.imphash.map_or_else(|| "-".to_string(), |h| format!("{}:{}", h.hex(), h.size))),
            ("tlsh", self.tlsh.map_or_else(|| "-".to_string(), |t| t.to_hex())),
            ("ssdeep", self.ssdeep.as_ref().map_or_else(|| "-".to_string(), |s| s.to_string())),
        ]
    }

    /// One text line for `scour scan --hashes`.
    pub fn scan_line(&self, path: &str) -> String {
        let f = self.fields();
        format!("{path}: HASHES {}", f.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(" "))
    }
}

/// Policy values for similarity matches (`--sim-policy`, `sim_policy`).
pub fn parse_policy(s: &str) -> Result<Policy> {
    Ok(match s.trim().to_ascii_lowercase().as_str() {
        "off" => Policy::Off,
        "report" => Policy::Report,
        "alert" => Policy::Alert,
        other => bail!("similarity policy {other:?}: use off, report or alert"),
    })
}

/// `scour hash [--json] FILE...`: exit status 0, or 2 when a file could not be read.
pub fn run_hash_cli(paths: &[String], json: bool, max_size: u64) -> Result<i32> {
    if paths.is_empty() {
        bail!("no files given");
    }
    let mut code = 0;
    for p in paths {
        let data = match read_limited(Path::new(p), max_size) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("scour: {p}: {e:#}");
                code = 2;
                continue;
            }
        };
        let h = Hashes::compute(&data);
        if json {
            let obj = h.json();
            println!("{{\"path\":{},{}", crate::http::json_escape(p), &obj[1..]);
        } else {
            for (k, v) in h.fields() {
                println!("{p}: {k} {v}");
            }
        }
    }
    Ok(code)
}

fn read_limited(p: &Path, max: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    let f = std::fs::File::open(p)?;
    if !f.metadata()?.is_file() {
        bail!("not a regular file");
    }
    let mut v = Vec::new();
    f.take(max + 1).read_to_end(&mut v)?;
    if v.len() as u64 > max {
        bail!("larger than {max} bytes (--max-file-size)");
    }
    Ok(v)
}

/// Default budget of expected false matches per compared object and hash kind: the TLSH
/// maximum and the ssdeep minimum are chosen at load from the number of listed digests and
/// the measured rates in [`rates`] (see the README).
pub const DEFAULT_BUDGET: f64 = 0.001;
/// Objects compared per scanned file: the file and PE objects found inside it.
pub const MAX_OBJECTS: usize = 64;
/// Findings kept per scanned file (the rest are counted).
pub const MAX_FINDINGS: usize = 20;
const MAX_HITS_PER_QUERY: usize = 64;
const MAX_SSDEEP_CANDIDATES: usize = 20_000;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MatchOptions {
    pub policy: Policy,
    /// Explicit TLSH maximum (`--sim-tlsh-max`); `None` chooses it from `budget`.
    pub tlsh_max: Option<u32>,
    /// Explicit ssdeep minimum (`--sim-ssdeep-min`); `None` chooses it from `budget`.
    pub ssdeep_min: Option<u32>,
    /// Expected false matches per object and hash kind (`--sim-budget`).
    pub budget: f64,
}

impl Default for MatchOptions {
    fn default() -> Self {
        MatchOptions { policy: Policy::Report, tlsh_max: None, ssdeep_min: None, budget: DEFAULT_BUDGET }
    }
}

impl MatchOptions {
    /// Cache-key bits for these options (with the database's load id).
    pub fn key(&self, load_id: u64) -> u64 {
        let t = self.tlsh_max.map_or(1023, |v| v.min(1022)) as u64;
        let s = self.ssdeep_min.map_or(255, |v| v.min(254)) as u64;
        (load_id << 20 ^ (self.policy as u64) << 18 ^ t << 8 ^ s) ^ self.budget.to_bits().rotate_left(29)
    }

    /// The thresholds in effect against `db`.
    pub fn thresholds(&self, db: &db::SimDb) -> Thresholds {
        let (_, _, nt, ns) = db.counts();
        let tlsh_max = self.tlsh_max.unwrap_or_else(|| rates::tlsh_max_for(nt as u64, self.budget));
        let ssdeep_min = self.ssdeep_min.unwrap_or_else(|| rates::ssdeep_min_for(ns as u64, self.budget));
        Thresholds {
            tlsh_max,
            ssdeep_min,
            tlsh_set: self.tlsh_max.is_some(),
            ssdeep_set: self.ssdeep_min.is_some(),
            tlsh_expected: (nt > 0).then(|| rates::tlsh_expected(tlsh_max, nt as u64)).flatten(),
            ssdeep_expected: (ns > 0).then(|| rates::ssdeep_expected(ssdeep_min, ns as u64)).flatten(),
            budget: self.budget,
        }
    }
}

/// Thresholds in effect for one database: chosen from the budget or given explicitly, with the
/// expected false matches per object they imply (`None` outside the measured range or for an
/// empty kind).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Thresholds {
    pub tlsh_max: u32,
    pub ssdeep_min: u32,
    pub tlsh_set: bool,
    pub ssdeep_set: bool,
    pub tlsh_expected: Option<f64>,
    pub ssdeep_expected: Option<f64>,
    pub budget: f64,
}

impl Thresholds {
    /// `TLSH distance <= N (budget, ~E false matches per object), ssdeep score >= M (...)`.
    pub fn describe(&self) -> String {
        let how = |set: bool, e: Option<f64>| {
            let src = if set { "set" } else { "from budget" };
            match e {
                Some(e) => format!("{src}, expected {e:.1e} false matches per object"),
                None => format!("{src}, outside the measured range"),
            }
        };
        format!(
            "TLSH distance <= {} ({}), ssdeep score >= {} ({}); budget {}",
            self.tlsh_max,
            how(self.tlsh_set, self.tlsh_expected),
            self.ssdeep_min,
            how(self.ssdeep_set, self.ssdeep_expected),
            self.budget
        )
    }

    fn json(&self) -> String {
        let e = |v: Option<f64>| v.map_or_else(|| "null".to_string(), |v| format!("{v:.3e}"));
        let src = |set: bool| if set { "\"option\"" } else { "\"budget\"" };
        format!(
            "\"tlsh_max\":{},\"tlsh_from\":{},\"ssdeep_min\":{},\"ssdeep_from\":{},\"budget\":{},\"expected_false_matches\":{{\"tlsh\":{},\"ssdeep\":{}}}",
            self.tlsh_max,
            src(self.tlsh_set),
            self.ssdeep_min,
            src(self.ssdeep_set),
            self.budget,
            e(self.tlsh_expected),
            e(self.ssdeep_expected)
        )
    }
}

/// Similarity hashes computed for the scanned file itself (`None`: not computed).
#[derive(Clone, Debug, Default)]
pub struct TopHashes {
    pub imphash: Option<Option<imphash::ImpHash>>,
    pub tlsh: Option<Option<tlsh::Tlsh>>,
    pub ssdeep: Option<ssdeep::Digest>,
}

/// One listed value an object is similar to.
#[derive(Clone, Debug)]
pub struct Finding {
    /// `Sim.Imphash.LABEL`, `Sim.Tlsh.LABEL` or `Sim.Ssdeep.LABEL`.
    pub name: String,
    pub kind: &'static str,
    pub feed: String,
    pub label: String,
    /// SHA-256 of the listed sample, when the list gave it.
    pub sample: Option<String>,
    /// The listed value and the object's value.
    pub listed: String,
    pub value: String,
    /// TLSH distance or ssdeep score (0 for import hashes).
    pub measure: u32,
    /// 0 for the scanned file, then PE objects inside it in scan order.
    pub object: usize,
    pub depth: u32,
    pub object_size: u64,
}

/// Similarity check result of one scanned file.
#[derive(Clone, Debug, Default)]
pub struct SimReport {
    pub policy: Policy,
    pub thresholds: Thresholds,
    /// Hashes of the scanned file, for `--hashes` / `hashes=1` without hashing it again.
    pub top: TopHashes,
    /// Objects whose hashes were compared.
    pub objects: usize,
    pub findings: Vec<Finding>,
    pub more_findings: u64,
    /// Distinct finding names in order of appearance.
    pub names: Vec<String>,
    /// A per-file limit was reached (objects, candidates).
    pub limited: bool,
}

impl SimReport {
    /// Names that count as detections (alert policy).
    pub fn alert_names(&self) -> &[String] {
        if self.policy == Policy::Alert { &self.names } else { &[] }
    }

    fn describe(f: &Finding) -> String {
        let how = match f.kind {
            "tlsh" => format!("tlsh distance {}", f.measure),
            "ssdeep" => format!("ssdeep score {}", f.measure),
            _ => "import hash".to_string(),
        };
        let mut s = format!("{how}, listed {}, list {}", f.listed, f.feed);
        if let Some(h) = &f.sample {
            s.push_str(&format!(", sample {h}"));
        }
        s.push_str(&format!(", object {}", f.object));
        if f.object > 0 {
            s.push_str(&format!(" (depth {}, {} bytes)", f.depth, f.object_size));
        }
        s
    }

    /// `PATH: NAME SIMILAR VALUE (details)` lines.
    pub fn text_lines(&self, path: &str) -> Vec<String> {
        let mut lines: Vec<String> = self.findings.iter().map(|f| format!("{path}: {} SIMILAR {} ({})", f.name, f.value, Self::describe(f))).collect();
        if self.more_findings > 0 {
            lines.push(format!("{path}: {} more similarity match(es) not shown", self.more_findings));
        }
        if self.limited {
            lines.push(format!("{path}: similarity check limits reached (at most {MAX_OBJECTS} objects per file, {MAX_SSDEEP_CANDIDATES} ssdeep candidates per object)"));
        }
        lines
    }

    /// `"similarity"` object of the `/scan` response.
    pub fn json(&self) -> String {
        let q = crate::http::json_escape;
        let findings: Vec<String> = self
            .findings
            .iter()
            .map(|f| {
                let measure = match f.kind {
                    "tlsh" => format!(",\"distance\":{}", f.measure),
                    "ssdeep" => format!(",\"score\":{}", f.measure),
                    _ => String::new(),
                };
                format!(
                    "{{\"name\":{},\"kind\":\"{}\",\"list\":{},\"label\":{},\"sample\":{},\"listed\":{},\"value\":{}{measure},\"object\":{},\"depth\":{},\"object_size\":{}}}",
                    q(&f.name),
                    f.kind,
                    q(&f.feed),
                    q(&f.label),
                    f.sample.as_deref().map_or_else(|| "null".to_string(), q),
                    q(&f.listed),
                    q(&f.value),
                    f.object,
                    f.depth,
                    f.object_size
                )
            })
            .collect();
        format!(
            "{{\"policy\":\"{}\",{},\"objects\":{},\"names\":[{}],\"findings\":[{}],\"more_findings\":{},\"limited\":{}}}",
            self.policy.name(),
            self.thresholds.json(),
            self.objects,
            self.names.iter().map(|n| q(n)).collect::<Vec<_>>().join(","),
            findings.join(","),
            self.more_findings,
            self.limited
        )
    }
}

/// Compares the scanned file and the PE objects inside it with a [`db::SimDb`]; fed by the
/// scanner (`engine::Scanner::check_similarity`).
pub struct Matcher<'a> {
    db: &'a db::SimDb,
    th: Thresholds,
    report: SimReport,
    /// Hash kinds the database lists (import hash, TLSH, ssdeep): only these are computed.
    want: (bool, bool, bool),
}

impl<'a> Matcher<'a> {
    pub fn new(db: &'a db::SimDb, opts: MatchOptions) -> Matcher<'a> {
        let (_, ni, nt, ns) = db.counts();
        let th = opts.thresholds(db);
        Matcher { db, th, report: SimReport { policy: opts.policy, thresholds: th, ..SimReport::default() }, want: (ni > 0, nt > 0, ns > 0) }
    }

    /// One object of the scan: the scanned file (depth 0) and every PE object are compared.
    pub fn visit(&mut self, data: &[u8], is_pe: bool, depth: u32) {
        if depth > 0 && !is_pe {
            return;
        }
        if self.report.objects >= MAX_OBJECTS {
            self.report.limited = true;
            return;
        }
        let object = self.report.objects;
        self.report.objects += 1;
        let size = data.len() as u64;
        let mut found: Vec<Finding> = Vec::new();
        let mut push = |db: &db::SimDb, kind: &'static str, sample: u32, listed: String, value: &str, measure: u32| {
            let s = db.sample(sample);
            let kind_name = match kind {
                "imphash" => "Imphash",
                "tlsh" => "Tlsh",
                _ => "Ssdeep",
            };
            found.push(Finding {
                name: format!("Sim.{kind_name}.{}", s.label),
                kind,
                feed: s.feed.to_string(),
                label: s.label.to_string(),
                sample: s.sha256.map(|h| crate::cvd::hex(&h)),
                listed,
                value: value.to_string(),
                measure,
                object,
                depth,
                object_size: size,
            });
        };
        let top = object == 0;
        if self.want.0 && is_pe {
            let h = imphash::imphash(data);
            if let Some(h) = &h {
                let value = format!("{}:{}", h.hex(), h.size);
                for (s, sz) in self.db.find_imphash(&h.md5, h.size).into_iter().take(MAX_HITS_PER_QUERY) {
                    let listed = if sz == db::ANY_SIZE { h.hex() } else { value.clone() };
                    push(self.db, "imphash", s, listed, &value, 0);
                }
            }
            if top {
                self.report.top.imphash = Some(h);
            }
        }
        if self.want.1 {
            let t = tlsh::hash(data);
            if let Some(t) = &t {
                let value = t.to_hex();
                let (mut hits, _) = self.db.find_tlsh(t, self.th.tlsh_max, MAX_HITS_PER_QUERY);
                hits.sort_by_key(|h| (h.distance, h.entry));
                for h in hits {
                    push(self.db, "tlsh", h.sample, self.db.tlsh_entry(h.entry).to_hex(), &value, h.distance);
                }
            }
            if top {
                self.report.top.tlsh = Some(t);
            }
        }
        if self.want.2 {
            let d = ssdeep::hash(data);
            // Digests of tiny or uniform data (first part under 7 characters) say nothing.
            if ssdeep::comparable(&d) {
                let value = d.to_string();
                let (cands, cut) = self.db.ssdeep_candidates(&d, MAX_SSDEEP_CANDIDATES);
                self.report.limited |= cut;
                let mut hits: Vec<(u32, u32, ssdeep::Digest, u32)> = Vec::new();
                for e in cands {
                    let (sample, listed) = self.db.ssdeep_entry(e as usize);
                    if !ssdeep::comparable(&listed) {
                        continue;
                    }
                    let score = ssdeep::compare(&d, &listed);
                    if score >= self.th.ssdeep_min.max(1) {
                        hits.push((100 - score, e, listed, sample));
                    }
                }
                hits.sort_by_key(|h| (h.0, h.1));
                for (inv, _, listed, sample) in hits.into_iter().take(MAX_HITS_PER_QUERY) {
                    push(self.db, "ssdeep", sample, listed.to_string(), &value, 100 - inv);
                }
            }
            if top {
                self.report.top.ssdeep = Some(d);
            }
        }
        for f in found {
            if !self.report.names.contains(&f.name) {
                self.report.names.push(f.name.clone());
            }
            if self.report.findings.len() < MAX_FINDINGS {
                self.report.findings.push(f);
            } else {
                self.report.more_findings += 1;
            }
        }
    }

    /// The result of the scan so far; the matcher starts over for the next file.
    pub fn finish(&mut self) -> SimReport {
        let fresh = SimReport { policy: self.report.policy, thresholds: self.th, ..SimReport::default() };
        std::mem::replace(&mut self.report, fresh)
    }
}

/// Add alert names to a scan's matches where they cannot displace a signature result (all-match
/// mode, or nothing else matched), as the URL alerts.
pub fn apply_alerts(rep: &SimReport, matches: &mut Vec<String>, allmatch: bool) {
    if !(allmatch || matches.is_empty()) {
        return;
    }
    for name in rep.alert_names() {
        if !matches.contains(name) {
            matches.push(name.clone());
        }
        if !allmatch {
            break;
        }
    }
}

/// The similarity database used by `scour serve`, reloaded when its file changes (with the
/// signature database checks and on SIGHUP), independently of the other databases.
pub struct SimDbSlot {
    pub path: Option<std::path::PathBuf>,
    cur: std::sync::RwLock<Option<std::sync::Arc<db::SimDb>>>,
    /// File that last failed to load, so a broken file is reported once.
    failed: std::sync::Mutex<Option<(u64, u64, i128, u64)>>,
}

impl SimDbSlot {
    pub fn open(path: Option<std::path::PathBuf>) -> Result<SimDbSlot> {
        let cur = match &path {
            Some(p) => Some(std::sync::Arc::new(db::SimDb::open(p)?)),
            None => None,
        };
        Ok(SimDbSlot { path, cur: std::sync::RwLock::new(cur), failed: std::sync::Mutex::new(None) })
    }

    pub fn current(&self) -> Option<std::sync::Arc<db::SimDb>> {
        self.cur.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Reload when the file changed (or always with `force`). `Ok(false)` if unchanged or unconfigured.
    pub fn reload(&self, force: bool) -> Result<bool> {
        let Some(p) = &self.path else { return Ok(false) };
        let md = std::fs::metadata(p).map_err(|e| anyhow::anyhow!("similarity database {}: {e}", p.display()))?;
        let id = crate::url::db::file_id(&md);
        let mut failed = self.failed.lock().unwrap_or_else(|e| e.into_inner());
        if !force && (self.current().is_some_and(|d| d.file_id == id) || *failed == Some(id)) {
            return Ok(false);
        }
        match db::SimDb::open(p) {
            Ok(new) => {
                *failed = None;
                *self.cur.write().unwrap_or_else(|e| e.into_inner()) = Some(std::sync::Arc::new(new));
                Ok(true)
            }
            Err(e) => {
                *failed = Some(id);
                Err(e)
            }
        }
    }

    /// [`SimDbSlot::summary`] and the thresholds `opts` give against the current database.
    pub fn describe(&self, opts: &MatchOptions) -> String {
        match self.current() {
            Some(d) => format!("{}; {}", self.summary(), opts.thresholds(&d).describe()),
            None => "none".to_string(),
        }
    }

    pub fn summary(&self) -> String {
        match self.current() {
            Some(d) => {
                let (m, i, t, s) = d.counts();
                format!("{i} import hashes, {t} TLSH, {s} ssdeep from {m} samples in {} list(s), {:.1} MiB", d.info.feeds.len(), d.file_bytes() as f64 / 1048576.0)
            }
            None => "none".to_string(),
        }
    }
}

/// `--sim-budget` / `sim_budget`: expected false matches per object and hash kind, above 0
/// and at most 1.
pub fn parse_budget(s: &str) -> Result<f64> {
    s.trim().parse::<f64>().ok().filter(|b| *b > 0.0 && *b <= 1.0).ok_or_else(|| anyhow::anyhow!("similarity budget {s:?}: expected a number above 0 and at most 1 (e.g. 0.001)"))
}

/// `--sim-tlsh-max` / `sim_tlsh_max`: 0 to 300.
pub fn parse_tlsh_max(s: &str) -> Result<u32> {
    s.trim().parse::<u32>().ok().filter(|&n| n <= 300).ok_or_else(|| anyhow::anyhow!("TLSH threshold {s:?}: expected a distance from 0 to 300"))
}

/// `--sim-ssdeep-min` / `sim_ssdeep_min`: 1 to 100.
pub fn parse_ssdeep_min(s: &str) -> Result<u32> {
    s.trim().parse::<u32>().ok().filter(|&n| (1..=100).contains(&n)).ok_or_else(|| anyhow::anyhow!("ssdeep threshold {s:?}: expected a score from 1 to 100"))
}

/// A digest given on the command line, or the digests of a file.
fn compare_operand(s: &str) -> Result<(Option<tlsh::Tlsh>, Option<ssdeep::Digest>)> {
    if let Some(t) = tlsh::Tlsh::parse(s) {
        return Ok((Some(t), None));
    }
    if let Some(d) = ssdeep::Digest::parse(s) {
        return Ok((None, Some(d)));
    }
    let data = read_limited(Path::new(s), 1 << 30).map_err(|e| anyhow::anyhow!("{s}: not a TLSH or ssdeep digest, and not readable as a file: {e:#}"))?;
    Ok((tlsh::hash(&data), Some(ssdeep::hash(&data))))
}

/// `scour hash --compare A B` (TLSH distance and ssdeep score) or `--compare -` (pairs from
/// stdin, `A<TAB>B` per line, printed back with the TLSH distance or ssdeep score, `-` when the
/// two cannot be compared).
pub fn run_compare_cli(args: &[String]) -> Result<()> {
    if args.len() == 2 {
        let (a, b) = (compare_operand(&args[0])?, compare_operand(&args[1])?);
        let mut any = false;
        if let (Some(x), Some(y)) = (&a.0, &b.0) {
            println!("tlsh distance {}", x.distance(y, true));
            any = true;
        }
        if let (Some(x), Some(y)) = (&a.1, &b.1) {
            println!("ssdeep score {}", ssdeep::compare(x, y));
            any = true;
        }
        if !any {
            bail!("nothing to compare (TLSH needs two TLSH digests or files of 50 bytes or more)");
        }
        return Ok(());
    }
    use std::io::{BufRead, Write};
    let stdin = std::io::stdin();
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for line in stdin.lock().lines() {
        let line = line?;
        let Some((a, b)) = line.split_once('\t') else { continue };
        let r = match (tlsh::Tlsh::parse(a), tlsh::Tlsh::parse(b), ssdeep::Digest::parse(a), ssdeep::Digest::parse(b)) {
            (Some(x), Some(y), _, _) => x.distance(&y, true).to_string(),
            (_, _, Some(x), Some(y)) => ssdeep::compare(&x, &y).to_string(),
            _ => "-".to_string(),
        };
        writeln!(out, "{a}\t{b}\t{r}")?;
    }
    Ok(())
}
