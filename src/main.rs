//! vulnscan — CLI entry point.
//!
//! Scans one or more web endpoints for common security weaknesses and
//! prints a summary, optionally exporting JSON and CSV reports.

mod checks;
mod findings;
mod report;
mod scanner;

use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, ValueEnum};

use findings::Severity;
use report::{build_report, render_csv, render_json, render_text};

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum SeverityArg {
    Info,
    Low,
    Medium,
    High,
}

impl From<SeverityArg> for Severity {
    fn from(a: SeverityArg) -> Severity {
        match a {
            SeverityArg::Info => Severity::Info,
            SeverityArg::Low => Severity::Low,
            SeverityArg::Medium => Severity::Medium,
            SeverityArg::High => Severity::High,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "vulnscan",
    version,
    about = "Scan web endpoints for common security weaknesses."
)]
struct Cli {
    /// One or more URLs to scan.
    urls: Vec<String>,

    /// Also read URLs from FILE (one per line; blank lines and '#' comments skipped).
    #[arg(short = 'l', long, value_name = "FILE")]
    list: Option<PathBuf>,

    /// Write a JSON report to FILE.
    #[arg(long, value_name = "FILE")]
    json: Option<PathBuf>,

    /// Write a CSV report (one row per finding) to FILE.
    #[arg(long, value_name = "FILE")]
    csv: Option<PathBuf>,

    /// Exit with code 1 if any finding reaches this severity (useful in CI).
    #[arg(long, value_enum, default_value_t = SeverityArg::High)]
    fail_on: SeverityArg,

    /// Only print a one-line summary per URL.
    #[arg(short, long)]
    quiet: bool,

    /// Per-request timeout in seconds.
    #[arg(long, default_value_t = 15, value_name = "SECONDS")]
    timeout: u64,
}

fn load_list(path: &PathBuf) -> Vec<String> {
    let content = std::fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("cannot read list file {}: {e}", path.display());
        std::process::exit(2);
    });
    content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

fn main() {
    let cli = Cli::parse();

    let mut urls = cli.urls.clone();
    if let Some(path) = &cli.list {
        urls.extend(load_list(path));
    }
    if urls.is_empty() {
        eprintln!("vulnscan: no URLs given (pass URLs or --list FILE)");
        std::process::exit(2);
    }

    let timeout = Duration::from_secs(cli.timeout);
    let mut raw = Vec::new();
    for url in &urls {
        if !cli.quiet {
            eprintln!("scanning {url} ...");
        }
        let scan = scanner::scan_url(url, timeout);
        let findings = checks::run_checks(&scan);
        raw.push((scan, findings));
    }

    let report = build_report(env!("CARGO_PKG_VERSION"), raw);

    if cli.quiet {
        for r in &report.results {
            println!(
                "{}  score {:>3}  grade {}  {} finding(s)",
                r.url,
                r.score,
                r.grade,
                r.findings.len()
            );
        }
    } else {
        print!("{}", render_text(&report));
    }

    if let Some(path) = &cli.json {
        std::fs::write(path, render_json(&report)).unwrap_or_else(|e| {
            eprintln!("cannot write JSON to {}: {e}", path.display());
            std::process::exit(2);
        });
        if !cli.quiet {
            eprintln!("JSON report written to {}", path.display());
        }
    }
    if let Some(path) = &cli.csv {
        std::fs::write(path, render_csv(&report)).unwrap_or_else(|e| {
            eprintln!("cannot write CSV to {}: {e}", path.display());
            std::process::exit(2);
        });
        if !cli.quiet {
            eprintln!("CSV report written to {}", path.display());
        }
    }

    let threshold = Severity::from(cli.fail_on);
    let worst = report
        .results
        .iter()
        .flat_map(|r| r.findings.iter())
        .map(|f| f.severity)
        .max()
        .unwrap_or(Severity::Info);
    if worst >= threshold {
        std::process::exit(1);
    }
}