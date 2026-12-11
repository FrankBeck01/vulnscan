# vulnscan — master manifest

Standalone Rust CLI that scans web endpoints for security weaknesses
(HTTPS enforcement, HSTS, CSP, clickjacking, nosniff, referrer/permissions
policy, cookie flags, info leaks, wide CORS). Outputs a human summary plus
optional JSON and CSV reports; `--fail-on <severity>` + exit code for CI.

## Files in the repo

1. `Cargo.toml`
2. `src/main.rs`
3. `src/findings.rs`
4. `src/scanner.rs`
5. `src/checks.rs`
6. `src/report.rs`
7. `README.md`
8. `.gitignore`

## Build & verify

```sh
cargo test          # unit tests + 2 integration tests using a local TcpListener
cargo clippy        # should be clean
cargo run --release -- https://example.com --json report.json --csv report.csv
```

## Key decisions

- **Redirects are followed manually** (`max_redirects(0)` + loop) so the
  full chain is recorded and `http -> https` enforcement can be audited.
  Cap of 10 hops; relative `Location` values resolved with the `url` crate.
- **All checks are pure functions over `ScanResult`** (headers stored as a
  lowercased `Vec<(String, String)>`, so repeated `set-cookie` survives).
  This makes every rule unit-testable with zero network access; the only
  network-dependent tests use a canned-response `std::net::TcpListener`.
- **Scoring**: 100 minus weights (high 25 / medium 10 / low 4 / info 1),
  clamped at 0, graded A/B/C/D/F.
- **CSV escaping**: quote + double-quote rule for `, " \n \r`.
- **Exit codes**: 0 ok, 1 any finding ≥ `--fail-on` (default: high), 2 bad input.

## v1.1 candidates

- TLS certificate expiry check (connect + inspect, warn < 30 days)
- Mixed-content / link scanning of the response body
- `--html` report output
- Concurrency across URLs (needs an async client or threads)