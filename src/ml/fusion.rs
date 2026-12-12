//! Conformal Multi-Signal Risk Fusion Engine.
//!
//! Combines orthogonal detection signals — Static ML (`MlReport`), 15-family structural &
//! behavioral heuristics (`heur::Report`), fuzzy similarity (`sim::SimReport`), and content
//! signals (`ScanSignals`) — into one calibrated `ThreatAssessment` with a clear risk tier
//! and an automatic `needs_sandbox` trigger for ambiguous gray-zone artifacts.

use super::MlReport;
use crate::engine::ScanSignals;
use crate::heur::Report as HeurReport;
use crate::sim::SimReport;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RiskTier {
    Clean,
    Low,
    Medium,
    High,
    Critical,
}

impl RiskTier {
    pub fn name(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ThreatAssessment {
    pub combined_score: f32,
    pub tier: RiskTier,
    /// True when the file falls in the ambiguous gray zone and should be detonated in the micro-sandbox.
    pub needs_sandbox: bool,
    pub reasons: Vec<String>,
}

impl ThreatAssessment {
    pub fn json(&self) -> String {
        let q = crate::http::json_escape;
        let reasons = self
            .reasons
            .iter()
            .map(|r| q(r))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"combined_score\":{:.4},\"tier\":{},\"needs_sandbox\":{},\"reasons\":[{reasons}]}}",
            self.combined_score,
            q(self.tier.name()),
            self.needs_sandbox,
        )
    }
}

/// Fuse all available static & ML evidence into one calibrated `ThreatAssessment`.
pub fn assess(
    sig_hits: usize,
    ml: Option<&MlReport>,
    heur: Option<&HeurReport>,
    sim: Option<&SimReport>,
    signals: &ScanSignals,
) -> ThreatAssessment {
    let mut score = 0.0f32;
    let mut reasons = Vec::new();

    if sig_hits > 0 {
        score = 1.0;
        reasons.push(format!("{sig_hits} signature match(es)"));
    }

    if let Some(m) = ml {
        let mut ml_s = m.score;
        if signals.signed && !m.malicious {
            // Valid Authenticode presence reduces borderline noise slightly without suppressing high-confidence hits
            ml_s *= 0.90;
        }
        if ml_s > score {
            score = ml_s;
        }
        if m.malicious {
            reasons.push(format!("{} {:.1}%", m.indicator, m.score * 100.0));
        } else if m.suspicious {
            reasons.push(format!("{} gray-zone {:.1}%", m.indicator, m.score * 100.0));
        }
    }

    if let Some(h) = heur {
        if h.score > 0 {
            let h_norm = ((h.score as f32) / (crate::heur::THRESHOLD as f32 * 1.4)).min(0.95);
            if h.score >= crate::heur::THRESHOLD {
                // Strong heuristic + moderate ML reinforces toward high confidence
                score = (score + 0.35 * (1.0 - score)).max(h_norm);
                if let Some(name) = h.name() {
                    reasons.push(format!("{name} (heur score {})", h.score));
                }
            } else if h.score >= 5 && score >= 0.40 {
                score = (score + 0.12).min(0.96);
                reasons.push(format!("corroborating heuristics (score {})", h.score));
            }
        }
    }

    if let Some(s) = sim {
        if !s.findings.is_empty() {
            score = score.max(0.88);
            reasons.push(format!("{} fuzzy similarity match(es)", s.findings.len()));
        }
    }

    if signals.is_polyglot {
        score = (score + 0.10).min(0.98);
        reasons.push("polyglot container".into());
    }
    if signals.suspicious_lnk {
        score = (score + 0.15).min(0.98);
        reasons.push("suspicious shortcut".into());
    }

    let tier = if sig_hits > 0 || score >= 0.95 {
        RiskTier::Critical
    } else if score >= 0.80 {
        RiskTier::High
    } else if score >= 0.50 {
        RiskTier::Medium
    } else if score >= 0.25 {
        RiskTier::Low
    } else {
        RiskTier::Clean
    };

    let needs_sandbox = sig_hits == 0
        && score >= 0.45
        && ml.is_none_or(|m| !m.malicious);

    ThreatAssessment {
        combined_score: score.clamp(0.0, 1.0),
        tier,
        needs_sandbox,
        reasons,
    }
}
