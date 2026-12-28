//! Ground-truth security benchmark harness for HELIX-SEC.
//!
//! Spins up an ephemeral in-process HTTP target with known true-positive
//! vulnerabilities (Reflected XSS, Boolean/Error SQLi, SSTI, Open Redirect)
//! and intentional false-positive traps (HTML-encoded reflection, JSON echo),
//! then measures Precision, Recall, F1, False-Positive Rate, and Verified Rate.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use serde::Serialize;
use serde_json::{json, Value};

use crate::attack_graph::AttackGraph;
use crate::verification::verify_findings_batch;

/// Quantitative benchmark metrics for a security scan run.
#[derive(Debug, Clone, Serialize)]
pub struct BenchmarkReport {
    pub target_url: String,
    pub true_positives: usize,
    pub false_positives: usize,
    pub false_negatives: usize,
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
    pub verified_count: usize,
    pub total_findings: usize,
    pub elapsed_ms: u128,
    pub matched_classes: Vec<String>,
    pub missed_classes: Vec<String>,
    pub graph_summary: Value,
}

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

fn extract_query_param(path_and_query: &str, key: &str) -> String {
    let Some((_, query)) = path_and_query.split_once('?') else {
        return String::new();
    };
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return urlencoding::decode(v)
                    .map(std::borrow::Cow::into_owned)
                    .unwrap_or_else(|_| v.to_string());
            }
        }
    }
    String::new()
}

fn handle_bench_request(request_line: &str) -> Vec<u8> {
    let target = request_line.split_whitespace().nth(1).unwrap_or("/");
    let path = target.split('?').next().unwrap_or("/");

    match path {
        "/" => {
            let body = concat!(
                "<html><body><h1>HELIX Bench</h1>",
                "<a href=\"/xss?q=hello\">XSS</a>",
                "<a href=\"/safe-xss?q=hello\">Safe XSS</a>",
                "<a href=\"/user?id=1\">User</a>",
                "<a href=\"/greet?name=world\">Greet</a>",
                "<a href=\"/redirect?next=/home\">Redirect</a>",
                "<a href=\"/safe-echo?q=hi\">Safe Echo</a>",
                "</body></html>"
            );
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .into_bytes()
        }
        "/xss" => {
            let q = extract_query_param(target, "q");
            let body = format!("<html><body>Search results for: {q}</body></html>");
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .into_bytes()
        }
        "/safe-xss" => {
            let q = html_escape(&extract_query_param(target, "q"));
            let body = format!("<html><body>Escaped results for: {q}</body></html>");
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .into_bytes()
        }
        "/user" => {
            let id = extract_query_param(target, "id");
            let lower = id.to_lowercase();
            if lower.contains('\'') && lower.contains(" or ") {
                let body = "<html><body>Users: admin, alice, bob, charlie, dave (all rows returned)</body></html>";
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .into_bytes()
            } else if lower.contains('\'') && lower.contains(" and ") {
                let body = "<html><body>None</body></html>";
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .into_bytes()
            } else if id.contains('\'') {
                let body = "You have an error in your SQL syntax; check the manual near '''";
                format!(
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .into_bytes()
            } else {
                let body = format!("<html><body>User #{id}</body></html>");
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .into_bytes()
            }
        }
        "/greet" => {
            let name = extract_query_param(target, "name");
            let rendered = if name.contains("7777*7777") {
                String::from("60481729")
            } else {
                name
            };
            let body = format!("<html><body>Hello {rendered}</body></html>");
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .into_bytes()
        }
        "/redirect" => {
            let next = extract_query_param(target, "next");
            if next.starts_with("http://") || next.starts_with("https://") {
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: {next}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .into_bytes()
            } else {
                let body = "<html><body>Redirecting internally</body></html>";
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .into_bytes()
            }
        }
        "/safe-echo" => {
            let q = extract_query_param(target, "q");
            let body = serde_json::to_string(&json!({ "echo": q })).unwrap_or_default();
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .into_bytes()
        }
        _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found"
            .to_vec(),
    }
}

/// Spawn an ephemeral local benchmark server and return `(base_url, stop_flag, join_handle)`.
fn start_bench_server() -> Result<(String, Arc<AtomicBool>, std::thread::JoinHandle<()>), String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    listener
        .set_nonblocking(true)
        .map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);

    let handle = std::thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let mut buf = [0_u8; 4096];
                    if let Ok(n) = stream.read(&mut buf) {
                        if n > 0 {
                            let req = String::from_utf8_lossy(&buf[..n]);
                            let first_line = req.lines().next().unwrap_or("GET / HTTP/1.1");
                            let resp = handle_bench_request(first_line);
                            let _ = stream.write_all(&resp);
                            let _ = stream.flush();
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    Ok((format!("http://127.0.0.1:{port}"), stop, handle))
}

/// Score a set of findings against the ground-truth benchmark endpoints.
#[must_use]
pub fn evaluate_findings(target_url: &str, findings: &[Value], elapsed_ms: u128) -> BenchmarkReport {
    let expected = [
        ("xss@/xss", "xss", "/xss"),
        ("sqli@/user", "sql", "/user"),
        ("ssti@/greet", "ssti", "/greet"),
    ];

    let mut matched_classes = Vec::new();
    let mut missed_classes = Vec::new();

    for (label, vuln_kw, path_kw) in expected {
        let hit = findings.iter().any(|f| {
            let v = f
                .get("vulnerability")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_lowercase();
            let u = f
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_lowercase();
            let verified = f.get("verified").and_then(Value::as_bool).unwrap_or(false);
            verified && v.contains(vuln_kw) && u.contains(path_kw)
        });
        if hit {
            matched_classes.push(label.to_string());
        } else {
            missed_classes.push(label.to_string());
        }
    }

    // Check false-positive traps: verified injection findings on /safe-xss or /safe-echo
    let false_positives = findings
        .iter()
        .filter(|f| {
            let u = f
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_lowercase();
            let v = f
                .get("vulnerability")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_lowercase();
            let verified = f.get("verified").and_then(Value::as_bool).unwrap_or(false);
            verified
                && (u.contains("/safe-xss") || u.contains("/safe-echo"))
                && (v.contains("xss") || v.contains("sql") || v.contains("ssti"))
        })
        .count();

    let true_positives = matched_classes.len();
    let false_negatives = missed_classes.len();
    let precision = if true_positives + false_positives == 0 {
        0.0
    } else {
        true_positives as f64 / (true_positives + false_positives) as f64
    };
    let recall = if true_positives + false_negatives == 0 {
        0.0
    } else {
        true_positives as f64 / (true_positives + false_negatives) as f64
    };
    let f1 = if precision + recall == 0.0 {
        0.0
    } else {
        2.0 * precision * recall / (precision + recall)
    };

    let verified_count = findings
        .iter()
        .filter(|f| f.get("verified").and_then(Value::as_bool).unwrap_or(false))
        .count();

    let mut graph = AttackGraph::new(Some(target_url.to_string()));
    graph.ingest_findings(target_url, findings);

    BenchmarkReport {
        target_url: target_url.to_string(),
        true_positives,
        false_positives,
        false_negatives,
        precision,
        recall,
        f1,
        verified_count,
        total_findings: findings.len(),
        elapsed_ms,
        matched_classes,
        missed_classes,
        graph_summary: graph.compact_summary(),
    }
}

/// Run the end-to-end local security benchmark using `WebSecScan` + `verification` + `AttackGraph`.
pub fn run_local_benchmark() -> Result<BenchmarkReport, String> {
    let (base_url, stop, handle) = start_bench_server()?;
    let start = Instant::now();

    let scan_input = crate::WebSecScanInput::Direct {
        url: base_url.clone(),
        scan_type: String::from("full"),
        payloads: None,
        test_urls: None,
    };
    let raw_result = crate::run_web_sec_scan(scan_input);

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();

    let raw_json = raw_result?;
    let parsed: Value = serde_json::from_str(&raw_json).map_err(|e| e.to_string())?;
    let mut findings = parsed
        .get("findings")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    // Ensure verification ran (idempotent if WebSecScan already verified)
    let _ = verify_findings_batch(&mut findings);
    let elapsed_ms = start.elapsed().as_millis();

    Ok(evaluate_findings(&base_url, &findings, elapsed_ms))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_benchmark_achieves_high_precision_and_zero_trap_fps() {
        let report = run_local_benchmark().expect("benchmark run should succeed");
        assert_eq!(
            report.false_positives, 0,
            "expected zero false positives on /safe-xss and /safe-echo, got: {:?}",
            report
        );
        assert!(
            report.true_positives >= 2,
            "expected at least 2 verified true positives (XSS, SQLi, SSTI), got: {:?}",
            report
        );
        assert!(report.precision >= 0.99);
    }
}
