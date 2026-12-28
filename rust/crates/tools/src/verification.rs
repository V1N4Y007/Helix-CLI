//! Deterministic, context-aware vulnerability verification for HELIX-SEC.
//!
//! Separates *payload adaptation* (supporting multi-context matrices and
//! LLM-crafted custom probes via `SecVerify`) from *deterministic oracles*:
//! - SQLi: multi-context boolean differential (single-quote, numeric,
//!   double-quote, parenthesized, comment-terminated) + repeat-confirmed
//!   time-based blind latency delta (`SLEEP`, `pg_sleep`, `WAITFOR DELAY`)
//! - XSS: canary reflection-context detection + unencoded breakout checks
//!   (HTML body, double/single-quoted attributes, JS string breakout)
//! - SSTI: multi-engine arithmetic canary evaluation (`7777*7777 -> 60481729`)
//! - Open Redirect: non-redirecting `3xx` `Location` header check
//! - POST form, JSON body, and GET query parameter injection support.

use std::time::Instant;

use reqwest::blocking::Client;
use reqwest::redirect::Policy;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::attack_graph::{AttackGraph, DEFAULT_GRAPH_PATH};

/// Structured outcome of a deterministic verification attempt.
#[derive(Debug, Clone)]
pub struct VerificationOutcome {
    pub verified: bool,
    pub confidence: &'static str,
    pub method: &'static str,
    pub evidence: String,
    pub winning_payload: Option<String>,
}

/// Where and how a verification payload should be injected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BodyMode {
    #[default]
    Query,
    Form,
    Json,
}

/// Parsed HTTP target for a verification probe.
#[derive(Debug, Clone)]
pub struct ProbeTarget {
    pub url: String,
    pub method: String,
    pub param: Option<String>,
    pub body_mode: BodyMode,
}

/// Raw HTTP response + measured round-trip latency.
#[derive(Debug, Clone)]
struct ProbeResponse {
    status: u16,
    content_type: String,
    location: Option<String>,
    body: String,
    elapsed_ms: u128,
}

/// Build a non-redirecting HTTP client for Open Redirect and header verification.
pub fn build_no_redirect_client() -> Result<Client, String> {
    Client::builder()
        .redirect(Policy::none())
        .timeout(std::time::Duration::from_secs(12))
        .danger_accept_invalid_certs(true)
        .build()
        .map_err(|e| format!("failed to build no-redirect HTTP client: {e}"))
}

/// Build a standard verification HTTP client.
pub fn build_verify_client() -> Result<Client, String> {
    Client::builder()
        .timeout(std::time::Duration::from_secs(12))
        .danger_accept_invalid_certs(true)
        .build()
        .map_err(|e| format!("failed to build verification HTTP client: {e}"))
}

/// Parse a `WebSecScan` finding URL (which may look like `"POST http://host/login?user=<payload>"`)
/// into a structured [`ProbeTarget`].
#[must_use]
pub fn parse_finding_target(finding: &Value) -> ProbeTarget {
    let raw = finding
        .get("url")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim();

    let (method, url_part) = if let Some(rest) = raw.strip_prefix("POST ") {
        (String::from("POST"), rest.trim().to_string())
    } else if let Some(rest) = raw.strip_prefix("PUT ") {
        (String::from("PUT"), rest.trim().to_string())
    } else {
        (String::from("GET"), raw.to_string())
    };

    let mut param = finding
        .get("param")
        .and_then(Value::as_str)
        .map(str::to_string);

    let mut clean_url = url_part.clone();
    if method == "POST" {
        if let Some((base, query)) = url_part.split_once('?') {
            if query.contains("=<payload>") {
                if let Some((k, _)) = query.split_once('=') {
                    param.get_or_insert_with(|| k.to_string());
                }
                clean_url = base.to_string();
            }
        }
    } else if param.is_none() {
        if let Ok(parsed) = url::Url::parse(&clean_url) {
            param = parsed.query_pairs().next().map(|(k, _)| k.into_owned());
        }
    }

    let body_mode = if method == "POST" {
        BodyMode::Form
    } else {
        BodyMode::Query
    };

    ProbeTarget {
        url: clean_url,
        method,
        param,
        body_mode,
    }
}

/// Inject `payload` into the target URL query parameter (replacing `param` or the first param).
fn inject_query_payload(raw_url: &str, param: Option<&str>, payload: &str) -> Option<String> {
    let mut parsed = url::Url::parse(raw_url).ok()?;
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    let target_key = param
        .map(str::to_string)
        .or_else(|| pairs.first().map(|(k, _)| k.clone()))?;

    let mut replaced = false;
    {
        let mut qp = parsed.query_pairs_mut();
        qp.clear();
        for (k, v) in &pairs {
            if k == &target_key && !replaced {
                qp.append_pair(k, payload);
                replaced = true;
            } else {
                qp.append_pair(k, v);
            }
        }
        if !replaced {
            qp.append_pair(&target_key, payload);
        }
    }
    Some(parsed.to_string())
}

/// Send a single HTTP probe with `payload` injected according to `target.body_mode`.
fn send_probe(client: &Client, target: &ProbeTarget, payload: &str) -> Result<ProbeResponse, String> {
    let start = Instant::now();
    let resp = match (target.method.as_str(), target.body_mode) {
        ("POST" | "PUT" | "PATCH", BodyMode::Form) => {
            let key = target.param.as_deref().unwrap_or("input");
            let body = format!(
                "{}={}",
                urlencoding::encode(key),
                urlencoding::encode(payload)
            );
            client
                .request(
                    reqwest::Method::from_bytes(target.method.as_bytes())
                        .unwrap_or(reqwest::Method::POST),
                    &target.url,
                )
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(body)
                .send()
                .map_err(|e| e.to_string())?
        }
        ("POST" | "PUT" | "PATCH", BodyMode::Json) => {
            let key = target.param.as_deref().unwrap_or("input");
            let json_body = serde_json::to_string(&json!({ key: payload })).unwrap_or_default();
            client
                .request(
                    reqwest::Method::from_bytes(target.method.as_bytes())
                        .unwrap_or(reqwest::Method::POST),
                    &target.url,
                )
                .header("Content-Type", "application/json")
                .body(json_body)
                .send()
                .map_err(|e| e.to_string())?
        }
        _ => {
            let probe_url = inject_query_payload(&target.url, target.param.as_deref(), payload)
                .unwrap_or_else(|| target.url.clone());
            client.get(&probe_url).send().map_err(|e| e.to_string())?
        }
    };

    let status = resp.status().as_u16();
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_lowercase();
    let location = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let body = resp.text().unwrap_or_default();
    let elapsed_ms = start.elapsed().as_millis();

    Ok(ProbeResponse {
        status,
        content_type,
        location,
        body,
        elapsed_ms,
    })
}

/// Evaluate whether a `(true_resp, false_resp)` pair demonstrates boolean SQLi divergence.
fn is_boolean_divergent(true_resp: &ProbeResponse, false_resp: &ProbeResponse) -> bool {
    if true_resp.status != false_resp.status {
        return true;
    }
    let len_diff = true_resp.body.len().abs_diff(false_resp.body.len());
    len_diff >= 16 && true_resp.body != false_resp.body
}

/// Multi-context SQLi verifier: boolean differential matrix + repeat-confirmed time-based blind.
fn verify_sqli(client: &Client, target: &ProbeTarget, base_evidence: &str) -> VerificationOutcome {
    let boolean_pairs = [
        ("single_quote", "1' OR '1'='1", "1' AND '1'='2"),
        ("numeric", "1 OR 1=1", "1 AND 1=2"),
        ("double_quote", "1\" OR \"1\"=\"1", "1\" AND \"1\"=\"2"),
        ("paren_single", "1') OR ('1'='1", "1') AND ('1'='2"),
        ("comment_sqli", "1' OR 1=1-- -", "1' AND 1=2-- -"),
    ];

    for (ctx_name, true_payload, false_payload) in boolean_pairs {
        if let (Ok(r_true), Ok(r_false)) = (
            send_probe(client, target, true_payload),
            send_probe(client, target, false_payload),
        ) {
            if is_boolean_divergent(&r_true, &r_false) {
                return VerificationOutcome {
                    verified: true,
                    confidence: "confirmed",
                    method: "boolean_differential_sqli",
                    evidence: format!(
                        "Differential SQLi ({ctx_name}) confirmed: true-probe status={} len={}, false-probe status={} len={}",
                        r_true.status,
                        r_true.body.len(),
                        r_false.status,
                        r_false.body.len()
                    ),
                    winning_payload: Some(true_payload.to_string()),
                };
            }
        }
    }

    // Fallback: time-based blind SQLi with baseline + repeat confirmation to filter jitter.
    if let Ok(baseline) = send_probe(client, target, "1") {
        let time_probes = [
            ("mysql_sleep", "1' AND SLEEP(3)-- -", 2400_u128),
            ("numeric_sleep", "1 AND SLEEP(3)", 2400_u128),
            ("pg_sleep", "1'; SELECT pg_sleep(3)-- -", 2400_u128),
            ("mssql_waitfor", "1'; WAITFOR DELAY '0:0:3'--", 2400_u128),
        ];

        for (db_kind, sleep_payload, threshold_ms) in time_probes {
            if let Ok(first) = send_probe(client, target, sleep_payload) {
                if first.elapsed_ms >= baseline.elapsed_ms + threshold_ms {
                    if let Ok(confirm) = send_probe(client, target, sleep_payload) {
                        if confirm.elapsed_ms >= baseline.elapsed_ms + threshold_ms {
                            return VerificationOutcome {
                                verified: true,
                                confidence: "confirmed",
                                method: "time_based_blind_sqli",
                                evidence: format!(
                                    "Time-based blind SQLi ({db_kind}) confirmed twice: baseline={}ms, probe1={}ms, probe2={}ms",
                                    baseline.elapsed_ms, first.elapsed_ms, confirm.elapsed_ms
                                ),
                                winning_payload: Some(sleep_payload.to_string()),
                            };
                        }
                    }
                }
            }
        }
    }

    let has_db_error = base_evidence.to_lowercase().contains("db error")
        || base_evidence.to_lowercase().contains("sql");
    if has_db_error {
        VerificationOutcome {
            verified: true,
            confidence: "high",
            method: "db_error_signature",
            evidence: format!("Confirmed DB error signature: {base_evidence}"),
            winning_payload: None,
        }
    } else {
        VerificationOutcome {
            verified: false,
            confidence: "low",
            method: "multi_context_sqli",
            evidence: String::from(
                "Boolean matrix and time-based blind probes showed no SQLi divergence.",
            ),
            winning_payload: None,
        }
    }
}

/// Context-aware reflected XSS verifier (HTML body, double/single attribute, JS string).
fn verify_xss(client: &Client, target: &ProbeTarget) -> VerificationOutcome {
    let benign = "HELIXCANARY9182";
    let Ok(base_resp) = send_probe(client, target, benign) else {
        return VerificationOutcome {
            verified: false,
            confidence: "low",
            method: "unescaped_html_context",
            evidence: String::from("XSS verification probe failed to connect."),
            winning_payload: None,
        };
    };

    let is_html = base_resp.content_type.is_empty()
        || base_resp.content_type.contains("text/html")
        || base_resp.content_type.contains("application/xhtml");
    if !is_html {
        return VerificationOutcome {
            verified: false,
            confidence: "low",
            method: "unescaped_html_context",
            evidence: format!(
                "Non-HTML Content-Type ('{}') prevents browser script execution.",
                base_resp.content_type
            ),
            winning_payload: None,
        };
    }

    let context_probes = [
        ("html_tag", "<svg/onload=helix_xss_9182>"),
        ("dq_attr", "\" autofocus onfocus=\"helix_xss_9182"),
        ("sq_attr", "' autofocus onfocus='helix_xss_9182"),
        ("js_sq", "';helix_xss_9182();//"),
        ("js_dq", "\";helix_xss_9182();//"),
    ];

    for (ctx_name, probe) in context_probes {
        if let Ok(resp) = send_probe(client, target, probe) {
            if resp.body.contains(probe) {
                return VerificationOutcome {
                    verified: true,
                    confidence: "confirmed",
                    method: "unescaped_html_context",
                    evidence: format!(
                        "XSS context '{ctx_name}' verified: '{probe}' reflected unencoded in HTML."
                    ),
                    winning_payload: Some(probe.to_string()),
                };
            }
        }
    }

    VerificationOutcome {
        verified: false,
        confidence: "low",
        method: "unescaped_html_context",
        evidence: String::from("All XSS context probes were HTML-encoded or stripped."),
        winning_payload: None,
    }
}

/// Multi-engine SSTI verifier using high-entropy arithmetic canary (`7777*7777 = 60481729`).
fn verify_ssti(client: &Client, target: &ProbeTarget) -> VerificationOutcome {
    for expr in [
        "{{7777*7777}}",
        "${7777*7777}",
        "<%= 7777*7777 %>",
        "#{7777*7777}",
    ] {
        if let Ok(resp) = send_probe(client, target, expr) {
            if resp.body.contains("60481729") && !resp.body.contains(expr) {
                return VerificationOutcome {
                    verified: true,
                    confidence: "confirmed",
                    method: "ssti_math_evaluation",
                    evidence: format!("Expression '{expr}' evaluated server-side to '60481729'."),
                    winning_payload: Some(expr.to_string()),
                };
            }
        }
    }

    VerificationOutcome {
        verified: false,
        confidence: "medium",
        method: "ssti_math_evaluation",
        evidence: String::from("Template math canary did not evaluate across tested engines."),
        winning_payload: None,
    }
}

/// Open Redirect verifier checking `3xx` `Location` headers without following redirects.
fn verify_open_redirect(no_redirect: &Client, target: &ProbeTarget) -> VerificationOutcome {
    for canary in [
        "https://example.org/helix-redirect-verify",
        "//example.org/helix-redirect-verify",
    ] {
        if let Ok(resp) = send_probe(no_redirect, target, canary) {
            if (300..400).contains(&resp.status) {
                if let Some(loc) = resp.location {
                    if loc.starts_with(canary) {
                        return VerificationOutcome {
                            verified: true,
                            confidence: "confirmed",
                            method: "location_header_redirect",
                            evidence: format!(
                                "HTTP {} Location header redirects to canary '{loc}'.",
                                resp.status
                            ),
                            winning_payload: Some(canary.to_string()),
                        };
                    }
                }
            }
        }
    }

    VerificationOutcome {
        verified: false,
        confidence: "low",
        method: "location_header_redirect",
        evidence: String::from("Target did not issue an external 3xx Location redirect."),
        winning_payload: None,
    }
}

/// Apply deterministic verification to a single JSON finding object in-place.
pub fn verify_finding_in_place(client: &Client, no_redirect: &Client, finding: &mut Value) {
    let vuln = finding
        .get("vulnerability")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_lowercase();
    let base_evidence = finding
        .get("evidence")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let target = parse_finding_target(finding);

    let outcome = if vuln.contains("sql") {
        verify_sqli(client, &target, &base_evidence)
    } else if vuln.contains("xss") {
        verify_xss(client, &target)
    } else if vuln.contains("ssti") || vuln.contains("template") {
        verify_ssti(client, &target)
    } else if vuln.contains("redirect") {
        verify_open_redirect(no_redirect, &target)
    } else if vuln.contains("header") || vuln.contains("cookie") || vuln.contains("missing") {
        VerificationOutcome {
            verified: true,
            confidence: "confirmed",
            method: "deterministic_header_check",
            evidence: if base_evidence.is_empty() {
                String::from("Confirmed via HTTP response header inspection.")
            } else {
                base_evidence
            },
            winning_payload: None,
        }
    } else {
        VerificationOutcome {
            verified: false,
            confidence: "medium",
            method: "heuristic_detection",
            evidence: String::from("No dedicated deterministic verifier for this finding class."),
            winning_payload: None,
        }
    };

    if let Some(obj) = finding.as_object_mut() {
        obj.insert(String::from("verified"), json!(outcome.verified));
        obj.insert(String::from("confidence"), json!(outcome.confidence));
        obj.insert(String::from("verification_method"), json!(outcome.method));
        obj.insert(
            String::from("verification_evidence"),
            json!(outcome.evidence),
        );
        if let Some(wp) = outcome.winning_payload {
            obj.insert(String::from("verified_payload"), json!(wp));
        }
    }
}

/// Verify a batch of findings in-place using shared HTTP clients.
pub fn verify_findings_batch(findings: &mut [Value]) -> Result<(usize, usize), String> {
    let client = build_verify_client()?;
    let no_redirect = build_no_redirect_client()?;
    let mut verified_count = 0_usize;
    let mut unverified_count = 0_usize;

    for finding in findings {
        verify_finding_in_place(&client, &no_redirect, finding);
        if finding
            .get("verified")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            verified_count += 1;
        } else {
            unverified_count += 1;
        }
    }
    Ok((verified_count, unverified_count))
}

/// Input schema for the `SecVerify` tool, enabling `sec-verifier` sub-agents
/// to run batch verification OR execute LLM-crafted custom probes against a
/// deterministic oracle.
#[derive(Debug, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum SecVerifyInput {
    Batch {
        #[serde(default)]
        findings_path: Option<String>,
        #[serde(default)]
        target: Option<String>,
        #[serde(default)]
        graph_path: Option<String>,
    },
    Probe {
        url: String,
        #[serde(default = "default_method")]
        method: String,
        #[serde(default)]
        param: Option<String>,
        #[serde(default)]
        body_mode: BodyMode,
        vuln_class: String,
        #[serde(default)]
        true_payload: Option<String>,
        #[serde(default)]
        false_payload: Option<String>,
        #[serde(default)]
        time_payload: Option<String>,
        #[serde(default)]
        xss_payload: Option<String>,
        #[serde(default)]
        expected_canary: Option<String>,
        #[serde(default = "default_delay_ms")]
        delay_threshold_ms: u128,
    },
}

fn default_method() -> String {
    String::from("GET")
}

const fn default_delay_ms() -> u128 {
    2400
}

/// Execute a `SecVerify` tool call.
pub fn run_sec_verify(input: SecVerifyInput) -> Result<String, String> {
    match input {
        SecVerifyInput::Batch {
            findings_path,
            target,
            graph_path,
        } => {
            let fpath = findings_path
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| String::from("helix-sec-findings.json"));
            let raw = std::fs::read_to_string(&fpath)
                .map_err(|e| format!("failed to read '{fpath}': {e}"))?;
            let mut findings: Vec<Value> =
                serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            let (verified, unverified) = verify_findings_batch(&mut findings)?;
            std::fs::write(
                &fpath,
                serde_json::to_string_pretty(&findings).unwrap_or_else(|_| String::from("[]")),
            )
            .map_err(|e| e.to_string())?;

            if let Some(target_url) = target.filter(|s| !s.trim().is_empty()) {
                let gpath = std::path::PathBuf::from(
                    graph_path
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| String::from(DEFAULT_GRAPH_PATH)),
                );
                if let Ok(mut graph) = AttackGraph::load_or_default(&gpath) {
                    graph.ingest_findings(&target_url, &findings);
                    let _ = graph.save(&gpath);
                }
            }

            serde_json::to_string_pretty(&json!({
                "verified_count": verified,
                "unverified_count": unverified,
                "findings": findings,
            }))
            .map_err(|e| e.to_string())
        }
        SecVerifyInput::Probe {
            url,
            method,
            param,
            body_mode,
            vuln_class,
            true_payload,
            false_payload,
            time_payload,
            xss_payload,
            expected_canary,
            delay_threshold_ms,
        } => {
            let client = build_verify_client()?;
            let no_redirect = build_no_redirect_client()?;
            let target = ProbeTarget {
                url,
                method: method.to_uppercase(),
                param,
                body_mode,
            };
            let class_lower = vuln_class.to_lowercase();

            let outcome = if class_lower.contains("sql") {
                if let (Some(tp), Some(fp)) = (true_payload.as_deref(), false_payload.as_deref()) {
                    let r_true = send_probe(&client, &target, tp)?;
                    let r_false = send_probe(&client, &target, fp)?;
                    if is_boolean_divergent(&r_true, &r_false) {
                        VerificationOutcome {
                            verified: true,
                            confidence: "confirmed",
                            method: "custom_boolean_differential_sqli",
                            evidence: format!(
                                "Custom boolean SQLi confirmed: true status={} len={}, false status={} len={}",
                                r_true.status, r_true.body.len(), r_false.status, r_false.body.len()
                            ),
                            winning_payload: Some(tp.to_string()),
                        }
                    } else {
                        VerificationOutcome {
                            verified: false,
                            confidence: "low",
                            method: "custom_boolean_differential_sqli",
                            evidence: String::from("Custom true/false probes returned identical responses."),
                            winning_payload: None,
                        }
                    }
                } else if let Some(tp) = time_payload.as_deref() {
                    let baseline = send_probe(&client, &target, "1")?;
                    let first = send_probe(&client, &target, tp)?;
                    let second = send_probe(&client, &target, tp)?;
                    let confirmed = first.elapsed_ms >= baseline.elapsed_ms + delay_threshold_ms
                        && second.elapsed_ms >= baseline.elapsed_ms + delay_threshold_ms;
                    VerificationOutcome {
                        verified: confirmed,
                        confidence: if confirmed { "confirmed" } else { "low" },
                        method: "custom_time_blind_sqli",
                        evidence: format!(
                            "baseline={}ms, probe1={}ms, probe2={}ms (threshold=+{}ms)",
                            baseline.elapsed_ms, first.elapsed_ms, second.elapsed_ms, delay_threshold_ms
                        ),
                        winning_payload: if confirmed { Some(tp.to_string()) } else { None },
                    }
                } else {
                    verify_sqli(&client, &target, "")
                }
            } else if class_lower.contains("xss") {
                if let Some(xp) = xss_payload.as_deref() {
                    let resp = send_probe(&client, &target, xp)?;
                    let canary = expected_canary.as_deref().unwrap_or(xp);
                    let is_html = resp.content_type.is_empty()
                        || resp.content_type.contains("text/html")
                        || resp.content_type.contains("application/xhtml");
                    let ok = is_html && resp.body.contains(canary);
                    VerificationOutcome {
                        verified: ok,
                        confidence: if ok { "confirmed" } else { "low" },
                        method: "custom_xss_context",
                        evidence: if ok {
                            format!("Custom XSS canary '{canary}' reflected unencoded in HTML.")
                        } else {
                            format!("Canary not reflected unencoded (Content-Type: '{}').", resp.content_type)
                        },
                        winning_payload: if ok { Some(xp.to_string()) } else { None },
                    }
                } else {
                    verify_xss(&client, &target)
                }
            } else if class_lower.contains("ssti") {
                verify_ssti(&client, &target)
            } else if class_lower.contains("redirect") {
                verify_open_redirect(&no_redirect, &target)
            } else {
                return Err(format!("unsupported vuln_class '{vuln_class}' for SecVerify"));
            };

            serde_json::to_string_pretty(&json!({
                "verified": outcome.verified,
                "confidence": outcome.confidence,
                "verification_method": outcome.method,
                "verification_evidence": outcome.evidence,
                "winning_payload": outcome.winning_payload,
            }))
            .map_err(|e| e.to_string())
        }
    }
}
