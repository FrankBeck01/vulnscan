//! Report model and renderers: human-readable text, JSON, and CSV.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::findings::{Finding, grade, score};
use crate::scanner::{RedirectHop, ScanResult};

#[derive(Serialize)]
pub struct UrlReport {
    pub url: String,
    pub final_url: String,
    pub status: u16,
    pub score: u32,
    pub grade: String,
    pub findings: Vec<Finding>,
    pub redirects: Vec<RedirectHop>,
}

#[derive(Serialize)]
pub struct ScanReport {
    pub generated_at_unix: u64,
    pub scanner_version: &'static str,
    pub results: Vec<UrlReport>,
}

pub fn build_report(version: &'static str, results: Vec<(ScanResult, Vec<Finding>)>) -> ScanReport {
    let generated_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let results = results
        .into_iter()
        .map(|(scan, findings)| {
            let s = score(&findings);
            UrlReport {
                url: scan.requested_url.clone(),
                final_url: scan.final_url.clone(),
                status: scan.status,
                score: s,
                grade: grade(s).to_string(),
                findings,
                redirects: scan.redirects.clone(),
            }
        })
        .collect();

    ScanReport {
        generated_at_unix,
        scanner_version: version,
        results,
    }
}

pub fn render_text(report: &ScanReport) -> String {
    let mut out = String::new();
    out.push_str("vulnscan report\n===============\n\n");

    for r in &report.results {
        out.push_str(&r.url);
        if r.final_url != r.url {
            out.push_str(&format!("  ->  {}", r.final_url));
        }
        out.push_str(&format!("  (HTTP {})\n", r.status));
        out.push_str(&format!(
            "  score {}/100  grade {}  —  {} finding(s)\n\n",
            r.score,
            r.grade,
            r.findings.len()
        ));

        let mut sorted: Vec<&Finding> = r.findings.iter().collect();
        sorted.sort_by(|a, b| b.severity.cmp(&a.severity));
        for f in sorted {
            out.push_str(&format!(
                "  [{:<6}] {}: {}\n         fix: {}\n",
                f.severity.label().to_uppercase(),
                f.check,
                f.detail,
                f.fix
            ));
        }
        out.push('\n');
    }

    out
}

pub fn render_json(report: &ScanReport) -> String {
    serde_json::to_pretty_string(report).expect("ScanReport is always serializable")
}

pub fn render_csv(report: &ScanReport) -> String {
    let mut out =
        String::from("url,final_url,status,score,grade,check,severity,detail,fix\n");

    for r in &report.results {
        if r.findings.is_empty() {
            out.push_str(&format!(
                "{},{},{},{},{},,,,,\n",
                csv_escape(&r.url),
                csv_escape(&r.final_url),
                r.status,
                r.score,
                csv_escape(&r.grade),
            ));
            continue;
        }
        for f in &r.findings {
            out.push_str(&format!(
                "{},{},{},{},{},{},{},{},{}\n",
                csv_escape(&r.url),
                csv_escape(&r.final_url),
                r.status,
                r.score,
                csv_escape(&r.grade),
                f.check,
                f.severity.label(),
                csv_escape(&f.detail),
                csv_escape(&f.fix),
            ));
        }
    }

    out
}

fn csv_escape(s: &str) -> String {
    if s.chars().any(|c| matches!(c, ',' | '"' | '\n' | '\r')) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_escapes_special_characters() {
        assert_eq!(csv_escape("plain"), "plain");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_escape("line\nbreak"), "\"line\nbreak\"");
    }

    #[test]
    fn report_scores_and_renders() {
        let scan = ScanResult {
            requested_url: "https://x.example/".into(),
            final_url: "https://x.example/".into(),
            status: 200,
            https: true,
            headers: vec![],
            redirects: vec![],
            body_len: 0,
            error: None,
        };
        let findings = crate::checks::run_checks(&scan);
        let report = build_report("0.1.0-test", vec![(scan, findings)]);

        assert_eq!(report.results.len(), 1);
        assert!(report.results[0].score < 100);

        let text = render_text(&report);
        assert!(text.contains("vulnscan report"));
        assert!(text.contains("https://x.example/"));

        let json: serde_json::Value = serde_json::from_str(&render_json(&report)).unwrap();
        assert_eq!(json["results"][0]["url"], "https://x.example/");

        let csv = render_csv(&report);
        assert!(csv.starts_with("url,final_url,status,score,grade,check,severity,detail,fix\n"));
    }
}