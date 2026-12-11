//! The actual security rules. Pure functions over `ScanResult`, so every
//! check is unit-testable without network access.

use crate::findings::{Finding, Severity};
use crate::scanner::ScanResult;

pub fn run_checks(r: &ScanResult) -> Vec<Finding> {
    let mut out = Vec::new();

    if let Some(err) = &r.error {
        out.push(Finding {
            check: "reachability",
            severity: Severity::High,
            detail: format!("request failed: {err}"),
            fix: "verify the URL is correct and the host is reachable".into(),
        });
        return out;
    }

    check_https_redirect(r, &mut out);
    check_hsts(r, &mut out);
    check_csp(r, &mut out);
    check_clickjacking(r, &mut out);
    check_content_type_options(r, &mut out);
    check_referrer_policy(r, &mut out);
    check_permissions_policy(r, &mut out);
    check_info_leaks(r, &mut out);
    check_cookies(r, &mut out);
    check_cors(r, &mut out);

    out
}

fn check_https_redirect(r: &ScanResult, out: &mut Vec<Finding>) {
    if r.requested_url.starts_with("http://")
        && !r.final_url.starts_with("https://")
    {
        out.push(Finding {
            check: "plain-http",
            severity: Severity::Medium,
            detail: "the site is served over plain HTTP and never redirects to HTTPS".into(),
            fix: "redirect all HTTP traffic to HTTPS (ideally with HSTS)".into(),
        });
    }
}

fn check_hsts(r: &ScanResult, out: &mut Vec<Finding>) {
    if r.https && r.header("strict-transport-security").is_none() {
        out.push(Finding {
            check: "missing-hsts",
            severity: Severity::Medium,
            detail: "HTTPS response has no Strict-Transport-Security header".into(),
            fix: "add Strict-Transport-Security: max-age=31536000; includeSubDomains"
                .into(),
        });
    }
}

fn check_csp(r: &ScanResult, out: &mut Vec<Finding>) {
    if r.header("content-security-policy").is_none() {
        out.push(Finding {
            check: "missing-csp",
            severity: Severity::Medium,
            detail: "no Content-Security-Policy header".into(),
            fix: "add a Content-Security-Policy restricting script/style sources"
                .into(),
        });
    }
}

fn check_clickjacking(r: &ScanResult, out: &mut Vec<Finding>) {
    let csp_blocks_frames = r
        .header("content-security-policy")
        .map(|csp| csp.to_ascii_lowercase().contains("frame-ancestors"))
        .unwrap_or(false);
    if r.header("x-frame-options").is_none() && !csp_blocks_frames {
        out.push(Finding {
            check: "clickjacking",
            severity: Severity::Medium,
            detail: "page can be framed by any site (no X-Frame-Options, no CSP frame-ancestors)"
                .into(),
            fix: "add X-Frame-Options: DENY (or SAMEORIGIN) or CSP frame-ancestors 'self'"
                .into(),
        });
    }
}

fn check_content_type_options(r: &ScanResult, out: &mut Vec<Finding>) {
    if r.header("x-content-type-options").is_none() {
        out.push(Finding {
            check: "missing-nosniff",
            severity: Severity::Low,
            detail: "no X-Content-Type-Options header".into(),
            fix: "add X-Content-Type-Options: nosniff".into(),
        });
    }
}

fn check_referrer_policy(r: &ScanResult, out: &mut Vec<Finding>) {
    if r.header("referrer-policy").is_none() {
        out.push(Finding {
            check: "missing-referrer-policy",
            severity: Severity::Low,
            detail: "no Referrer-Policy header".into(),
            fix: "add Referrer-Policy: strict-origin-when-cross-origin".into(),
        });
    }
}

fn check_permissions_policy(r: &ScanResult, out: &mut Vec<Finding>) {
    if r.header("permissions-policy").is_none() {
        out.push(Finding {
            check: "missing-permissions-policy",
            severity: Severity::Info,
            detail: "no Permissions-Policy header".into(),
            fix: "add a Permissions-Policy disabling unused browser features".into(),
        });
    }
}

fn check_info_leaks(r: &ScanResult, out: &mut Vec<Finding>) {
    if let Some(server) = r.header("server") {
        if server.chars().any(|c| c.is_ascii_digit()) {
            out.push(Finding {
                check: "server-banner",
                severity: Severity::Info,
                detail: format!("Server header discloses software/version: {server}"),
                fix: "shorten or remove the Server header if practical".into(),
            });
        }
    }
    if let Some(powerby) = r.header("x-powered-by") {
        out.push(Finding {
            check: "x-powered-by",
            severity: Severity::Low,
            detail: format!("X-Powered-By header discloses stack details: {powerby}"),
            fix: "remove the X-Powered-By header".into(),
        });
    }
}

#[derive(Debug)]
pub struct CookieFlags {
    pub name: String,
    pub secure: bool,
    pub httponly: bool,
    pub samesite: Option<String>,
}

pub fn parse_cookie(set_cookie: &str) -> CookieFlags {
    let mut name = String::new();
    let mut secure = false;
    let mut httponly = false;
    let mut samesite = None;

    for (i, part) in set_cookie.split(';').enumerate() {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if i == 0 {
            name = part
                .split('=')
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            if name.is_empty() {
                name = "<unnamed>".into();
            }
            continue;
        }
        let lower = part.to_ascii_lowercase();
        if lower == "secure" {
            secure = true;
        } else if lower == "httponly" {
            httponly = true;
        } else if let Some(value) = lower.strip_prefix("samesite=") {
            samesite = Some(value.trim().to_string());
        }
    }

    CookieFlags {
        name,
        secure,
        httponly,
        samesite,
    }
}

fn check_cookies(r: &ScanResult, out: &mut Vec<Finding>) {
    for cookie in r.header_values("set-cookie") {
        let flags = parse_cookie(cookie);

        if !flags.secure {
            out.push(Finding {
                check: "cookie-missing-secure",
                severity: Severity::Medium,
                detail: format!("cookie '{}' is not marked Secure", flags.name),
                fix: "add the Secure attribute so the cookie travels only over HTTPS".into(),
            });
        }
        if !flags.httponly {
            out.push(Finding {
                check: "cookie-missing-httponly",
                severity: Severity::Medium,
                detail: format!("cookie '{}' is readable by JavaScript (no HttpOnly)", flags.name),
                fix: "add the HttpOnly attribute unless script access is required".into(),
            });
        }
        match &flags.samesite {
            None => out.push(Finding {
                check: "cookie-missing-samesite",
                severity: Severity::Low,
                detail: format!("cookie '{}' has no SameSite attribute", flags.name),
                fix: "set SameSite=Lax (or Strict) explicitly".into(),
            }),
            Some(ss) if ss == "none" && !flags.secure => out.push(Finding {
                check: "cookie-samesite-none-insecure",
                severity: Severity::Medium,
                detail: format!(
                    "cookie '{}' uses SameSite=None without Secure",
                    flags.name
                ),
                fix: "SameSite=None requires the Secure attribute in modern browsers".into(),
            }),
            _ => {}
        }
    }
}

fn check_cors(r: &ScanResult, out: &mut Vec<Finding>) {
    if r.header("access-control-allow-origin").map(str::trim) == Some("*") {
        out.push(Finding {
            check: "wide-cors",
            severity: Severity::Low,
            detail: "Access-Control-Allow-Origin: * allows any origin".into(),
            fix: "restrict CORS to the specific origins that need it".into(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result(requested: &str, final_url: &str, headers: Vec<(&str, &str)>) -> ScanResult {
        ScanResult {
            requested_url: requested.into(),
            final_url: final_url.into(),
            status: 200,
            https: final_url.starts_with("https://"),
            headers: headers
                .into_iter()
                .map(|(h, v)| (h.to_string(), v.to_string()))
                .collect(),
            redirects: Vec::new(),
            body_len: 0,
            error: None,
        }
    }

    fn checks_of(r: &ScanResult) -> Vec<String> {
        run_checks(r).into_iter().map(|f| f.check.to_string()).collect()
    }

    #[test]
    fn well_configured_site_has_no_findings() {
        let r = result(
            "https://good.example/",
            "https://good.example/",
            vec![
                ("strict-transport-security", "max-age=31536000; includeSubDomains"),
                ("content-security-policy", "default-src 'self'; frame-ancestors 'none'"),
                ("x-content-type-options", "nosniff"),
                ("referrer-policy", "strict-origin-when-cross-origin"),
                ("permissions-policy", "geolocation=()"),
            ],
        );
        assert!(checks_of(&r).is_empty(), "unexpected: {:?}", checks_of(&r));
    }

    #[test]
    fn bare_https_site_flags_missing_headers() {
        let r = result("https://bare.example/", "https://bare.example/", vec![]);
        let checks = checks_of(&r);
        assert!(checks.contains(&"missing-hsts".to_string()));
        assert!(checks.contains(&"missing-csp".to_string()));
        assert!(checks.contains(&"clickjacking".to_string()));
        assert!(checks.contains(&"missing-nosniff".to_string()));
        assert!(checks.contains(&"missing-referrer-policy".to_string()));
        assert!(checks.contains(&"missing-permissions-policy".to_string()));
    }

    #[test]
    fn cookie_flags_are_checked() {
        let r = result(
            "https://cook.example/",
            "https://cook.example/",
            vec![
                ("strict-transport-security", "max-age=1"),
                ("content-security-policy", "frame-ancestors 'none'"),
                ("x-content-type-options", "nosniff"),
                ("referrer-policy", "no-referrer"),
                ("permissions-policy", "x=()"),
                ("set-cookie", "session=abc123"),
            ],
        );
        let checks = checks_of(&r);
        assert!(checks.contains(&"cookie-missing-secure".to_string()));
        assert!(checks.contains(&"cookie-missing-httponly".to_string()));
        assert!(checks.contains(&"cookie-missing-samesite".to_string()));
    }

    #[test]
    fn cookie_parser_extracts_flags() {
        let flags = parse_cookie("id=42; Path=/; Secure; HttpOnly; SameSite=Lax");
        assert_eq!(flags.name, "id");
        assert!(flags.secure);
        assert!(flags.httponly);
        assert_eq!(flags.samesite.as_deref(), Some("lax"));

        let flags = parse_cookie("tok=x; SameSite=None");
        assert!(!flags.secure);
        assert_eq!(flags.samesite.as_deref(), Some("none"));
    }

    #[test]
    fn info_leaks_and_cors_flagged() {
        let r = result(
            "https://leak.example/",
            "https://leak.example/",
            vec![
                ("strict-transport-security", "max-age=1"),
                ("content-security-policy", "frame-ancestors 'none'"),
                ("x-content-type-options", "nosniff"),
                ("referrer-policy", "no-referrer"),
                ("permissions-policy", "x=()"),
                ("server", "Microsoft-IIS/10.0"),
                ("x-powered-by", "ASP.NET"),
                ("access-control-allow-origin", "*"),
            ],
        );
        let checks = checks_of(&r);
        assert!(checks.contains(&"server-banner".to_string()));
        assert!(checks.contains(&"x-powered-by".to_string()));
        assert!(checks.contains(&"wide-cors".to_string()));
    }

    #[test]
    fn plain_http_without_redirect_flagged() {
        let r = result("http://plain.example/", "http://plain.example/", vec![]);
        assert!(checks_of(&r).contains(&"plain-http".to_string()));
    }
}