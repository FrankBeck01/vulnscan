//! HTTP fetching: scans a URL, following redirects manually so the whole
//! chain is recorded (needed to audit http -> https enforcement).

use std::time::Duration;

use serde::Serialize;

pub const MAX_REDIRECTS: usize = 10;

#[derive(Debug, Clone, Serialize)]
pub struct RedirectHop {
    pub status: u16,
    pub location: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanResult {
    pub requested_url: String,
    pub final_url: String,
    pub status: u16,
    pub https: bool,
    /// All response headers of the FINAL response, names lowercased.
    /// `set-cookie` appears once per cookie.
    pub headers: Vec<(String, String)>,
    pub redirects: Vec<RedirectHop>,
    pub body_len: usize,
    pub error: Option<String>,
}

impl ScanResult {
    /// First value of a header (case-insensitive name).
    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(h, _)| *h == name)
            .map(|(_, v)| v.as_str())
    }

    /// All values of a header (e.g. every `set-cookie`).
    pub fn header_values(&self, name: &str) -> Vec<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .filter(|(h, _)| *h == name)
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

pub fn scan_url(url: &str, timeout: Duration) -> ScanResult {
    let agent = ureq::AgentBuilder::new()
        .timeout(timeout)
        .timeout_connect(timeout)
        .max_redirects(0)
        .build();

    let mut current = url.to_string();
    let mut redirects: Vec<RedirectHop> = Vec::new();
    let mut hops = 0usize;

    loop {
        let resp = match agent.get(&current).call() {
            Ok(r) => r,
            Err(e) => {
                return ScanResult {
                    requested_url: url.to_string(),
                    final_url: current.clone(),
                    status: 0,
                    https: current.starts_with("https://"),
                    headers: Vec::new(),
                    redirects,
                    body_len: 0,
                    error: Some(e.to_string()),
                };
            }
        };

        let status = resp.status();
        let is_redirect = (300..400).contains(&status);
        let location = if is_redirect {
            resp.header("location")
                .unwrap_or("")
                .to_string()
        } else {
            String::new()
        };

        let headers = resp
            .headers_iter()
            .map(|(n, v)| (n.to_ascii_lowercase(), v.to_string()))
            .collect();
        let body_len = resp.into_string().map(|s| s.len()).unwrap_or(0);

        if is_redirect {
            redirects.push(RedirectHop {
                status,
                location: location.clone(),
            });
            if location.is_empty() || hops >= MAX_REDIRECTS {
                return make_result(url, current, status, headers, redirects, body_len);
            }
            current = resolve_url(&current, &location).unwrap_or_else(|_| location.clone());
            hops += 1;
        } else {
            return make_result(url, current, status, headers, redirects, body_len);
        }
    }
}

fn make_result(
    requested_url: String,
    final_url: String,
    status: u16,
    headers: Vec<(String, String)>,
    redirects: Vec<RedirectHop>,
    body_len: usize,
) -> ScanResult {
    ScanResult {
        requested_url,
        final_url,
        status,
        https: final_url.starts_with("https://"),
        headers,
        redirects,
        body_len,
        error: None,
    }
}

fn resolve_url(base: &str, location: &str) -> Result<String, url::ParseError> {
    let mut u = url::Url::parse(base)?;
    Ok(u.join(location)?.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn read_request(stream: &mut std::net::TcpStream) {
        let mut buf = [0u8; 4096];
        // Read whatever arrives; a single read is enough for our test requests.
        let _ = stream.read(&mut buf);
    }

    #[test]
    fn scans_canned_response() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                read_request(&mut stream);
                let body = "hello";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nSet-Cookie: a=1; Secure\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let r = scan_url(&format!("http://{addr}/"), Duration::from_secs(5));
        assert_eq!(r.status, 200);
        assert!(r.header("set-cookie").is_some());
        assert_eq!(r.body_len, 5);
        assert!(r.error.is_none());
    }

    #[test]
    fn follows_redirects_and_detects_plain_http() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let second = format!("http://{addr}/second");

        std::thread::spawn(move || {
            let (mut s1, _) = listener.accept().unwrap();
            read_request(&mut s1);
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: {second}\r\nContent-Length: 0\r\n\r\n"
            );
            let _ = s1.write_all(resp.as_bytes());

            let (mut s2, _) = listener.accept().unwrap();
            read_request(&mut s2);
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
            let _ = s2.write_all(resp.as_bytes());
        });

        let r = scan_url(&format!("http://{addr}/first"), Duration::from_secs(5));
        assert_eq!(r.redirects.len(), 1);
        assert_eq!(r.status, 200);
        assert!(r.final_url.ends_with("/second"));
        assert!(!r.https);

        let findings = crate::checks::run_checks(&r);
        assert!(findings.iter().any(|f| f.check == "plain-http"));
    }
}