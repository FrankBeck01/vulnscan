# vulnscan

A small standalone CLI that probes web endpoints for common security
weaknesses and reports what it finds, with an optional machine-readable
export.

## What it checks

| Check | Severity | Notes |
|---|---|---|
| `plain-http` | medium | Site served over HTTP with no redirect to HTTPS |
| `missing-hsts` | medium | No `Strict-Transport-Security` on HTTPS responses |
| `missing-csp` | medium | No `Content-Security-Policy` |
| `clickjacking` | medium | No `X-Frame-Options` and no CSP `frame-ancestors` |
| `cookie-missing-secure` | medium | Cookie without the `Secure` attribute |
| `cookie-missing-httponly` | medium | Cookie readable by JavaScript |
| `cookie-samesite-none-insecure` | medium | `SameSite=None` without `Secure` |
| `missing-nosniff` | low | No `X-Content-Type-Options: nosniff` |
| `missing-referrer-policy` | low | No `Referrer-Policy` |
| `x-powered-by` | low | Stack details disclosed via `X-Powered-By` |
| `wide-cors` | low | `Access-Control-Allow-Origin: *` |
| `cookie-missing-samesite` | low | Cookie with no explicit `SameSite` |
| `missing-permissions-policy` | info | No `Permissions-Policy` |
| `server-banner` | info | `Server` header discloses software/version |
| `reachability` | high | The request itself failed |

Each finding also carries a suggested fix. Scores start at 100 and lose
points per finding (high −25, medium −10, low −4, info −1), mapped to a
letter grade (A ≥ 90, B ≥ 80, C ≥ 65, D ≥ 50, F below).

## Usage

```sh
# Scan one or more URLs, print the full report
cargo run --release -- https://example.com https://example.org

# Export JSON + CSV
cargo run --release -- https://example.com --json report.json --csv report.csv

# Scan a list of URLs from a file (one per line, # comments allowed)
cargo run --release -- --list sites.txt

# One-line summaries only
cargo run --release -- --list sites.txt --quiet

# CI-friendly: exit non-zero if anything medium or worse is found
cargo run --release -- --list sites.txt --fail-on medium
```

Exit codes: `0` success, `1` a finding met the `--fail-on` threshold,
`2` bad input (no URLs, unreadable list file, unwritable report).

## Layout

- `src/main.rs` — CLI parsing, orchestration, exit codes
- `src/scanner.rs` — HTTP fetch with manual redirect following
- `src/checks.rs` — the security rules (pure functions over `ScanResult`)
- `src/findings.rs` — severity/finding model, scoring, grading
- `src/report.rs` — text / JSON / CSV renderers

## Dependencies

`clap` (CLI), `ureq` (HTTP), `url` (redirect resolution), `serde` /
`serde_json` (JSON output). No async runtime.