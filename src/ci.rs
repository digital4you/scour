//! CI / Pre-Commit Security Gate (`scour ci-check`) with SARIF 2.1.0 output.
//!
//! Scans pull requests, release artifacts, or directories for:
//! 1. Known malware signatures & YARA rules (when `--db` is supplied)
//! 2. Pure-Rust Zero-Day ML (embedded `Scour-Script v3` + `MalConv-Nano` Byte-CNN + optional `.scml`)
//! 3. **Trojan Source** BiDi override characters (`U+202A..=U+202E`, `U+2066..=U+2069`)
//! 4. **Invisible Unicode Tag Steganography** (`U+E0000..=U+E007F`) & **AI Prompt Injections**
//!
//! Outputs clean terminal diagnostics or GitHub Code Scanning **SARIF 2.1.0** (`--sarif FILE`).

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Debug)]
pub struct CiFinding {
    pub path: String,
    pub rule_id: String,
    pub level: &'static str, // "error" | "warning"
    pub message: String,
    pub line: usize,
}

#[derive(Clone, Debug, Default)]
pub struct CiReport {
    pub files_scanned: usize,
    pub findings: Vec<CiFinding>,
}

impl CiReport {
    pub fn has_errors(&self) -> bool {
        self.findings.iter().any(|f| f.level == "error")
    }

    pub fn to_sarif_json(&self) -> String {
        let q = crate::http::json_escape;
        let results: Vec<String> = self
            .findings
            .iter()
            .map(|f| {
                format!(
                    "{{\"ruleId\":{},\"level\":{},\"message\":{{\"text\":{}}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":{}}},\"region\":{{\"startLine\":{}}}}}}}]}}",
                    q(&f.rule_id),
                    q(f.level),
                    q(&f.message),
                    q(&f.path),
                    f.line.max(1)
                )
            })
            .collect();
        format!(
            "{{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{{\"tool\":{{\"driver\":{{\"name\":\"scour\",\"version\":{},\"informationUri\":\"https://github.com/digital4you/scour\"}}}},\"results\":[{}]}}]}}",
            q(env!("CARGO_PKG_VERSION")),
            results.join(",")
        )
    }
}

pub struct CiOptions {
    pub db_path: Option<PathBuf>,
    pub ml_db_path: Option<PathBuf>,
    pub git_diff_base: Option<String>,
    pub fail_on_prompt: bool,
    pub fail_on_bidi: bool,
    pub paths: Vec<PathBuf>,
}

/// Collect git-changed paths relative to `base` (e.g., `origin/main` or `--staged`).
pub fn git_changed_paths(base: &str) -> Result<Vec<PathBuf>> {
    let args = if base == "staged" || base == "--staged" {
        vec!["diff", "--cached", "--name-only", "--diff-filter=ACM"]
    } else {
        vec!["diff", "--name-only", "--diff-filter=ACM", base]
    };
    let out = Command::new("git").args(args).output().context("running git diff")?;
    if !out.status.success() {
        anyhow::bail!("git diff failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .collect())
}

pub fn run_ci_check(opts: &CiOptions) -> Result<CiReport> {
    let db = match &opts.db_path {
        Some(p) => Some(crate::db::Db::open(p)?),
        None => None,
    };
    let ml_bundle = match &opts.ml_db_path {
        Some(p) if p.is_file() => crate::ml::MlBundle::load_file(p).ok(),
        _ => None,
    };

    let mut targets: Vec<PathBuf> = Vec::new();
    if let Some(base) = &opts.git_diff_base {
        targets.extend(git_changed_paths(base)?);
    }
    for p in &opts.paths {
        collect_files(p, &mut targets);
    }

    let mut rep = CiReport::default();
    let limits = crate::engine::Limits {
        alert_prompt_injection: opts.fail_on_prompt,
        ..crate::engine::Limits::default()
    };

    for path in targets {
        let Ok(md) = std::fs::symlink_metadata(&path) else { continue };
        if !md.file_type().is_file() || md.len() == 0 || md.len() > (64 << 20) {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else { continue };
        rep.files_scanned += 1;
        let display_path = path.to_string_lossy().replace('\\', "/");

        // 1. Signature + ML scan (if DB supplied)
        if let Some(ref db_ref) = db {
            let mut sc = crate::engine::Scanner::new(db_ref, &limits);
            if let Some(ref ml) = ml_bundle {
                sc.check_ml(ml, crate::url::extract::Policy::Alert);
            } else if let Some(emb) = crate::ml::embedded_script_bundle() {
                sc.check_ml(emb, crate::url::extract::Policy::Alert);
            }
            let scan = sc.scan_report(&bytes, true);
            for m in scan.matches {
                rep.findings.push(CiFinding {
                    path: display_path.clone(),
                    rule_id: format!("scour.malware.{m}"),
                    level: "error",
                    message: format!("Malware / policy signature match: {m}"),
                    line: 1,
                });
            }
        } else if let Some(ml_res) = crate::ml::evaluate_embedded_script(&bytes) {
            if ml_res.score >= ml_res.threshold_alert {
                rep.findings.push(CiFinding {
                    path: display_path.clone(),
                    rule_id: "scour.ml.script".into(),
                    level: "error",
                    message: format!("Embedded Script ML zero-day alert (score {:.3})", ml_res.score),
                    line: 1,
                });
            }
        }

        // 2. Trojan Source BiDi + Invisible Unicode Tags + Prompt-Injection Firewall
        let pr = crate::prompt_shield::analyze(&bytes);
        if pr.bidi_controls > 0 {
            let line = first_bidi_line(&bytes).unwrap_or(1);
            rep.findings.push(CiFinding {
                path: display_path.clone(),
                rule_id: "scour.trojan-source.bidi".into(),
                level: if opts.fail_on_bidi { "error" } else { "warning" },
                message: format!(
                    "Detected {} BiDi Trojan Source override character(s) (CVE-2021-42574)",
                    pr.bidi_controls
                ),
                line,
            });
        }
        if pr.decoded_tag_payload.is_some() {
            rep.findings.push(CiFinding {
                path: display_path.clone(),
                rule_id: "scour.stego.unicode-tags".into(),
                level: if opts.fail_on_prompt { "error" } else { "warning" },
                message: format!(
                    "Hidden Unicode Tag ASCII smuggling detected ({} invisible chars): {:?}",
                    pr.invisible_chars,
                    pr.decoded_tag_payload.as_deref().unwrap_or("")
                ),
                line: 1,
            });
        } else if pr.alert {
            let cats: Vec<&str> = pr.findings.iter().map(|f| f.category).collect();
            rep.findings.push(CiFinding {
                path: display_path.clone(),
                rule_id: "scour.prompt-injection".into(),
                level: if opts.fail_on_prompt { "error" } else { "warning" },
                message: format!(
                    "Prompt-injection / hidden instruction detected (score {:.2}): {}",
                    pr.score,
                    cats.join(", ")
                ),
                line: 1,
            });
        }
    }

    Ok(rep)
}

fn collect_files(p: &Path, out: &mut Vec<PathBuf>) {
    if p.is_file() {
        out.push(p.to_path_buf());
        return;
    }
    let Ok(rd) = std::fs::read_dir(p) else { return };
    for e in rd.flatten() {
        let ep = e.path();
        let name = e.file_name();
        let ns = name.to_string_lossy();
        if ns == ".git" || ns == "target" || ns == "node_modules" {
            continue;
        }
        if ep.is_dir() {
            collect_files(&ep, out);
        } else if ep.is_file() {
            out.push(ep);
        }
    }
}

fn first_bidi_line(bytes: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(bytes).ok()?;
    for (idx, line) in text.lines().enumerate() {
        if line.chars().any(|c| matches!(c as u32, 0x202A..=0x202E | 0x2066..=0x2069)) {
            return Some(idx + 1);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ci_check_catches_trojan_source_bidi_and_emits_sarif() {
        let tmp = std::env::temp_dir().join(format!("scour-ci-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let bad = tmp.join("auth.rs");
        // Line 2 has a Trojan Source RLO character U+202E
        std::fs::write(&bad, "fn is_admin() -> bool {\n    let ok = true; // \u{202E} false\n    ok\n}\n").unwrap();
        let rep = run_ci_check(&CiOptions {
            db_path: None,
            ml_db_path: None,
            git_diff_base: None,
            fail_on_prompt: true,
            fail_on_bidi: true,
            paths: vec![tmp.clone()],
        })
        .unwrap();
        assert_eq!(rep.files_scanned, 1);
        assert!(rep.has_errors());
        assert!(rep.findings.iter().any(|f| f.rule_id == "scour.trojan-source.bidi" && f.line == 2));
        let sarif = rep.to_sarif_json();
        assert!(sarif.contains("\"version\":\"2.1.0\""));
        assert!(sarif.contains("scour.trojan-source.bidi"));
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
