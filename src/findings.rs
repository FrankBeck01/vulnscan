//! Finding / severity model and scoring.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }

    /// Points subtracted from a perfect score of 100 for each finding.
    fn weight(&self) -> u32 {
        match self {
            Severity::Info => 1,
            Severity::Low => 4,
            Severity::High => 25,
            Severity::Medium => 10,
        }
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    /// Stable identifier of the rule that fired, e.g. "missing-csp".
    pub check: &'static str,
    pub severity: Severity,
    pub detail: String,
    pub fix: String,
}

/// 100 minus the sum of finding weights, clamped at 0.
pub fn score(findings: &[Finding]) -> u32 {
    let penalty: u32 = findings.iter().map(|f| f.severity.weight()).sum();
    100u32.saturating_sub(penalty)
}

pub fn grade(score: u32) -> &'static str {
    match score {
        90.. => "A",
        80..=89 => "B",
        65..=79 => "C",
        50..=64 => "D",
        _ => "F",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(sev: Severity) -> Finding {
        Finding {
            check: "test",
            severity: sev,
            detail: String::new(),
            fix: String::new(),
        }
    }

    #[test]
    fn score_starts_at_100_and_clamps_at_zero() {
        assert_eq!(score(&[]), 100);
        let all_high = vec![
            finding(Severity::High),
            finding(Severity::High),
            finding(Severity::High),
            finding(Severity::High),
            finding(Severity::High),
        ];
        assert_eq!(score(&all_high), 0);
        assert_eq!(score(&[finding(Severity::Low)]), 96);
    }

    #[test]
    fn grade_boundaries() {
        assert_eq!(grade(100), "A");
        assert_eq!(grade(90), "A");
        assert_eq!(grade(85), "B");
        assert_eq!(grade(80), "B");
        assert_eq!(grade(70), "C");
        assert_eq!(grade(65), "C");
        assert_eq!(grade(55), "D");
        assert_eq!(grade(50), "D");
        assert_eq!(grade(10), "F");
    }

    #[test]
    fn severity_orders_low_to_high() {
        assert!(Severity::Low < Severity::Medium);
        assert!(Severity::Medium < Severity::High);
        assert!(Severity::Info < Severity::Low);
    }
}