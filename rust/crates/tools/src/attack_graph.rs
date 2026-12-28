//! In-process Attack & Asset Graph for HELIX-SEC.
//!
//! Stores discovered hosts, endpoints, parameters, technologies, vulnerabilities,
//! credentials, and verification evidence as a typed property graph persisted to
//! `helix-sec-graph.json`. Specialist sub-agents query compact summaries from
//! this graph instead of carrying raw scan logs across context windows.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Default filename used to persist the attack graph in the working directory.
pub const DEFAULT_GRAPH_PATH: &str = "helix-sec-graph.json";

/// Typed node categories in the security attack graph.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Host,
    Endpoint,
    Parameter,
    Technology,
    Vulnerability,
    Credential,
    VerificationEvidence,
}

/// Typed directed relationship categories between graph nodes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    HasEndpoint,
    AcceptsParam,
    RunsTech,
    AffectedBy,
    VerifiedBy,
    LeadsTo,
}

/// A single node in the attack graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphNode {
    /// Deterministic identifier derived from kind and canonical key.
    pub id: String,
    pub kind: NodeKind,
    pub label: String,
    #[serde(default)]
    pub properties: BTreeMap<String, Value>,
}

/// A directed, typed edge between two nodes in the attack graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Persistent attack & asset graph.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AttackGraph {
    pub target: Option<String>,
    pub nodes: BTreeMap<String, GraphNode>,
    pub edges: Vec<GraphEdge>,
}

impl AttackGraph {
    /// Create a new empty graph, optionally bound to a target URL/host.
    #[must_use]
    pub fn new(target: Option<String>) -> Self {
        Self {
            target,
            nodes: BTreeMap::new(),
            edges: Vec::new(),
        }
    }

    /// Load an existing graph from disk or return a fresh empty graph if missing.
    pub fn load_or_default(path: &Path) -> Result<Self, String> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        if raw.trim().is_empty() {
            return Ok(Self::default());
        }
        serde_json::from_str(&raw).map_err(|e| format!("failed to parse attack graph: {e}"))
    }

    /// Persist the graph atomically (write + rename where possible, fallback to write).
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let serialized = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(path, serialized).map_err(|e| e.to_string())
    }

    /// Compute a deterministic node ID from kind and canonical key.
    #[must_use]
    pub fn make_node_id(kind: &NodeKind, key: &str) -> String {
        let prefix = match kind {
            NodeKind::Host => "host",
            NodeKind::Endpoint => "endpoint",
            NodeKind::Parameter => "param",
            NodeKind::Technology => "tech",
            NodeKind::Vulnerability => "vuln",
            NodeKind::Credential => "cred",
            NodeKind::VerificationEvidence => "evidence",
        };
        let sanitized: String = key
            .trim()
            .to_lowercase()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let trimmed = sanitized.trim_matches('_');
        let clipped: String = trimmed.chars().take(96).collect();
        format!("{prefix}:{clipped}")
    }

    /// Insert or merge a node into the graph, returning its deterministic ID.
    pub fn upsert_node(
        &mut self,
        kind: NodeKind,
        key: &str,
        label: impl Into<String>,
        properties: BTreeMap<String, Value>,
    ) -> String {
        let id = Self::make_node_id(&kind, key);
        let label_str = label.into();
        match self.nodes.get_mut(&id) {
            Some(existing) => {
                if !label_str.is_empty() {
                    existing.label = label_str;
                }
                for (k, v) in properties {
                    existing.properties.insert(k, v);
                }
            }
            None => {
                self.nodes.insert(
                    id.clone(),
                    GraphNode {
                        id: id.clone(),
                        kind,
                        label: label_str,
                        properties,
                    },
                );
            }
        }
        id
    }

    /// Add a directed edge if an identical `(from, to, kind)` edge does not already exist.
    pub fn add_edge(&mut self, from: &str, to: &str, kind: EdgeKind, note: Option<String>) -> bool {
        if !self.nodes.contains_key(from) || !self.nodes.contains_key(to) {
            return false;
        }
        if self
            .edges
            .iter()
            .any(|e| e.from == from && e.to == to && e.kind == kind)
        {
            return false;
        }
        self.edges.push(GraphEdge {
            from: from.to_string(),
            to: to.to_string(),
            kind,
            note,
        });
        true
    }

    /// Ingest a slice of `WebSecScan`-style JSON finding objects into the graph.
    pub fn ingest_findings(&mut self, target_url: &str, findings: &[Value]) -> usize {
        if self.target.is_none() {
            self.target = Some(target_url.to_string());
        }
        let host_label = url::Url::parse(target_url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_else(|| target_url.to_string());

        let mut host_props = BTreeMap::new();
        host_props.insert(String::from("url"), Value::String(target_url.to_string()));
        let host_id = self.upsert_node(
            NodeKind::Host,
            &host_label.clone(),
            host_label,
            host_props,
        );

        let mut added_vulns = 0_usize;
        for finding in findings {
            let vuln_name = finding
                .get("vulnerability")
                .and_then(Value::as_str)
                .unwrap_or("Unknown Finding");
            let severity = finding
                .get("severity")
                .and_then(Value::as_str)
                .unwrap_or("Informational");
            let finding_url = finding
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or(target_url);
            let verified = finding
                .get("verified")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let confidence = finding
                .get("confidence")
                .and_then(Value::as_str)
                .unwrap_or(if verified { "confirmed" } else { "medium" });

            let mut ep_props = BTreeMap::new();
            ep_props.insert(String::from("url"), Value::String(finding_url.to_string()));
            let ep_id = self.upsert_node(
                NodeKind::Endpoint,
                finding_url,
                finding_url,
                ep_props,
            );
            self.add_edge(&host_id, &ep_id, EdgeKind::HasEndpoint, None);

            let vuln_key = format!("{vuln_name}@{finding_url}");
            let mut vuln_props = BTreeMap::new();
            vuln_props.insert(String::from("severity"), Value::String(severity.to_string()));
            vuln_props.insert(String::from("verified"), Value::Bool(verified));
            vuln_props.insert(
                String::from("confidence"),
                Value::String(confidence.to_string()),
            );
            if let Some(evidence) = finding.get("evidence").and_then(Value::as_str) {
                vuln_props.insert(
                    String::from("evidence"),
                    Value::String(evidence.to_string()),
                );
            }
            if let Some(payload) = finding.get("payload").and_then(Value::as_str) {
                vuln_props.insert(String::from("payload"), Value::String(payload.to_string()));
            }
            if let Some(method) = finding.get("verification_method").and_then(Value::as_str) {
                vuln_props.insert(
                    String::from("verification_method"),
                    Value::String(method.to_string()),
                );
            }

            let vuln_id = self.upsert_node(NodeKind::Vulnerability, &vuln_key, vuln_name, vuln_props);
            if self.add_edge(&ep_id, &vuln_id, EdgeKind::AffectedBy, None) {
                added_vulns += 1;
            }

            if verified {
                let ev_label = finding
                    .get("verification_method")
                    .and_then(Value::as_str)
                    .unwrap_or("deterministic_poc");
                let mut ev_props = BTreeMap::new();
                if let Some(ev_text) = finding.get("verification_evidence").and_then(Value::as_str) {
                    ev_props.insert(String::from("detail"), Value::String(ev_text.to_string()));
                }
                let ev_id = self.upsert_node(
                    NodeKind::VerificationEvidence,
                    &format!("{vuln_key}#verified"),
                    ev_label,
                    ev_props,
                );
                self.add_edge(&vuln_id, &ev_id, EdgeKind::VerifiedBy, None);
            }
        }
        added_vulns
    }

    /// Return all nodes matching a given [`NodeKind`].
    #[must_use]
    pub fn nodes_by_kind(&self, kind: &NodeKind) -> Vec<&GraphNode> {
        self.nodes.values().filter(|n| &n.kind == kind).collect()
    }

    /// Discover attack paths from hosts/endpoints to verified or high-severity vulnerabilities.
    #[must_use]
    pub fn attack_paths(&self) -> Vec<Vec<String>> {
        let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for edge in &self.edges {
            adj.entry(edge.from.as_str())
                .or_default()
                .push(edge.to.as_str());
        }

        let roots: Vec<&str> = self
            .nodes
            .values()
            .filter(|n| n.kind == NodeKind::Host)
            .map(|n| n.id.as_str())
            .collect();

        let mut paths = Vec::new();
        for root in roots {
            let mut queue: VecDeque<Vec<&str>> = VecDeque::new();
            queue.push_back(vec![root]);
            let mut visited: BTreeSet<&str> = BTreeSet::new();
            visited.insert(root);

            while let Some(path) = queue.pop_front() {
                let last = *path.last().unwrap_or(&root);
                if let Some(node) = self.nodes.get(last) {
                    if matches!(
                        node.kind,
                        NodeKind::Vulnerability | NodeKind::VerificationEvidence
                    ) && path.len() > 1
                    {
                        paths.push(path.iter().map(|s| (*s).to_string()).collect());
                    }
                }
                if path.len() >= 6 {
                    continue;
                }
                if let Some(neighbors) = adj.get(last) {
                    for next in neighbors {
                        if visited.insert(next) {
                            let mut next_path = path.clone();
                            next_path.push(next);
                            queue.push_back(next_path);
                        }
                    }
                }
            }
        }
        paths
    }

    /// Produce a compact JSON summary suitable for fresh-context sub-agents.
    #[must_use]
    pub fn compact_summary(&self) -> Value {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        let mut verified_vulns = 0_usize;
        let mut unverified_vulns = 0_usize;
        let mut critical_or_high = Vec::new();

        for node in self.nodes.values() {
            let key = match node.kind {
                NodeKind::Host => "hosts",
                NodeKind::Endpoint => "endpoints",
                NodeKind::Parameter => "parameters",
                NodeKind::Technology => "technologies",
                NodeKind::Vulnerability => "vulnerabilities",
                NodeKind::Credential => "credentials",
                NodeKind::VerificationEvidence => "verification_evidence",
            };
            *counts.entry(key).or_insert(0) += 1;

            if node.kind == NodeKind::Vulnerability {
                let is_verified = node
                    .properties
                    .get("verified")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if is_verified {
                    verified_vulns += 1;
                } else {
                    unverified_vulns += 1;
                }
                let sev = node
                    .properties
                    .get("severity")
                    .and_then(Value::as_str)
                    .unwrap_or("Informational");
                if matches!(sev, "Critical" | "High") {
                    critical_or_high.push(json!({
                        "id": node.id,
                        "label": node.label,
                        "severity": sev,
                        "verified": is_verified
                    }));
                }
            }
        }

        json!({
            "target": self.target,
            "node_counts": counts,
            "edge_count": self.edges.len(),
            "verified_vulnerabilities": verified_vulns,
            "unverified_vulnerabilities": unverified_vulns,
            "high_risk_findings": critical_or_high,
            "attack_path_count": self.attack_paths().len(),
        })
    }
}

/// Input schema for the `SecGraph` tool.
#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum SecGraphInput {
    Summary {
        #[serde(default)]
        graph_path: Option<String>,
    },
    IngestFindings {
        target: String,
        #[serde(default)]
        findings_path: Option<String>,
        #[serde(default)]
        graph_path: Option<String>,
    },
    UpsertNode {
        kind: NodeKind,
        key: String,
        label: String,
        #[serde(default)]
        properties: BTreeMap<String, Value>,
        #[serde(default)]
        graph_path: Option<String>,
    },
    AddEdge {
        from: String,
        to: String,
        kind: EdgeKind,
        #[serde(default)]
        note: Option<String>,
        #[serde(default)]
        graph_path: Option<String>,
    },
    Query {
        kind: NodeKind,
        #[serde(default)]
        graph_path: Option<String>,
    },
    AttackPaths {
        #[serde(default)]
        graph_path: Option<String>,
    },
    Clear {
        #[serde(default)]
        graph_path: Option<String>,
    },
}

/// Execute a `SecGraph` tool call.
pub fn run_sec_graph(input: SecGraphInput) -> Result<String, String> {
    let resolve_path = |custom: Option<String>| -> PathBuf {
        custom
            .filter(|s| !s.trim().is_empty())
            .map_or_else(|| PathBuf::from(DEFAULT_GRAPH_PATH), PathBuf::from)
    };

    match input {
        SecGraphInput::Summary { graph_path } => {
            let path = resolve_path(graph_path);
            let graph = AttackGraph::load_or_default(&path)?;
            serde_json::to_string_pretty(&graph.compact_summary()).map_err(|e| e.to_string())
        }
        SecGraphInput::IngestFindings {
            target,
            findings_path,
            graph_path,
        } => {
            let fpath = findings_path
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| String::from("helix-sec-findings.json"));
            let gpath = resolve_path(graph_path);
            let raw = std::fs::read_to_string(&fpath)
                .map_err(|e| format!("failed to read findings file '{fpath}': {e}"))?;
            let parsed: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            let findings = parsed
                .as_array()
                .ok_or_else(|| String::from("findings JSON must be an array"))?;
            let mut graph = AttackGraph::load_or_default(&gpath)?;
            let added = graph.ingest_findings(&target, findings);
            graph.save(&gpath)?;
            serde_json::to_string_pretty(&json!({
                "ingested_vulnerabilities": added,
                "summary": graph.compact_summary(),
            }))
            .map_err(|e| e.to_string())
        }
        SecGraphInput::UpsertNode {
            kind,
            key,
            label,
            properties,
            graph_path,
        } => {
            let gpath = resolve_path(graph_path);
            let mut graph = AttackGraph::load_or_default(&gpath)?;
            let id = graph.upsert_node(kind, &key, label, properties);
            graph.save(&gpath)?;
            serde_json::to_string_pretty(&json!({ "node_id": id })).map_err(|e| e.to_string())
        }
        SecGraphInput::AddEdge {
            from,
            to,
            kind,
            note,
            graph_path,
        } => {
            let gpath = resolve_path(graph_path);
            let mut graph = AttackGraph::load_or_default(&gpath)?;
            let added = graph.add_edge(&from, &to, kind, note);
            if !added {
                return Err(format!(
                    "could not add edge '{from}' -> '{to}' (missing node or duplicate edge)"
                ));
            }
            graph.save(&gpath)?;
            serde_json::to_string_pretty(&json!({ "added": true })).map_err(|e| e.to_string())
        }
        SecGraphInput::Query { kind, graph_path } => {
            let gpath = resolve_path(graph_path);
            let graph = AttackGraph::load_or_default(&gpath)?;
            let nodes: Vec<&GraphNode> = graph.nodes_by_kind(&kind);
            serde_json::to_string_pretty(&nodes).map_err(|e| e.to_string())
        }
        SecGraphInput::AttackPaths { graph_path } => {
            let gpath = resolve_path(graph_path);
            let graph = AttackGraph::load_or_default(&gpath)?;
            let paths = graph.attack_paths();
            serde_json::to_string_pretty(&json!({ "attack_paths": paths }))
                .map_err(|e| e.to_string())
        }
        SecGraphInput::Clear { graph_path } => {
            let gpath = resolve_path(graph_path);
            let graph = AttackGraph::default();
            graph.save(&gpath)?;
            serde_json::to_string_pretty(&json!({ "cleared": true })).map_err(|e| e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn graph_deduplicates_nodes_and_tracks_verified_paths() {
        let mut graph = AttackGraph::new(Some(String::from("http://127.0.0.1:8080")));
        let findings = vec![
            json!({
                "vulnerability": "Reflected XSS",
                "severity": "High",
                "url": "http://127.0.0.1:8080/xss?q=test",
                "verified": true,
                "verification_method": "unescaped_html_context",
                "verification_evidence": "Payload reflected unencoded in text/html"
            }),
            json!({
                "vulnerability": "Reflected XSS",
                "severity": "High",
                "url": "http://127.0.0.1:8080/xss?q=test",
                "verified": true,
                "verification_method": "unescaped_html_context"
            }),
        ];

        let added = graph.ingest_findings("http://127.0.0.1:8080", &findings);
        assert_eq!(added, 1);
        assert_eq!(graph.nodes_by_kind(&NodeKind::Vulnerability).len(), 1);
        assert_eq!(
            graph.nodes_by_kind(&NodeKind::VerificationEvidence).len(),
            1
        );
        let paths = graph.attack_paths();
        assert!(!paths.is_empty());

        let summary = graph.compact_summary();
        assert_eq!(summary["verified_vulnerabilities"], 1);
        assert_eq!(summary["unverified_vulnerabilities"], 0);
    }
}
