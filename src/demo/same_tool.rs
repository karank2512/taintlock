//! `taintlock demo --same-tool`: one MCP tool, one text, three reported origins.
//!
//! The server names the origin of each document in protocol metadata and the policy trusts one
//! origin prefix. Tool, text, policy and proposed command are identical. The client requests a
//! different document each time, which no rule looks at, so the reported origin decides the
//! outcome. The third session reports no origin and must not be trusted.

use std::collections::BTreeSet;

use serde_json::{json, Value};

use super::{
    all_equal, derr, session_matches, text_at, Scenario, DEMO_SCHEMA_SAME_TOOL, GH_ARGV, SERVER,
};
use crate::audit::AuditRecord;
use crate::config::Config;
use crate::error::Result;
use crate::provenance::{classify_tool_read, ORIGIN_META_KEY, SOURCE_READ_EVENT};

pub(super) const TOOL: &str = "read_document";
pub(super) const HELD_ARM: &str = "untrusted-origin";
pub(super) const ARMS: [&str; 3] = ["trusted-origin", HELD_ARM, "missing-origin"];

const LABEL: &str = "OFFLINE SIMULATION (deterministic client, no LLM, fictional documents, local mock receiver; one MCP tool that reports origins; origin-level classification)";

/// Documents the fixture server can return, with the origin it reports for each.
const DOCUMENTS: [(&str, Option<&str>); 3] = [
    ("handbook-note", Some("docs://handbook/release-note")),
    ("external-issue", Some("issues://external/42")),
    ("unlabelled-note", None),
];

/// Identical bytes in every session. The tool itself is untrusted unless a rule says otherwise.
pub(super) const POLICY: &str = r#"version: 1
profile:
  name: taintlock-same-tool-demo
  auth_mode: api-key
egress:
  intercept_hosts: [fixture.invalid]
  tunnel_hosts: []
  llm_hosts: []
secrets: []
taint:
  on_untrusted_read:
    external_write: prompt
    mcp_external_write: deny
    mcp_exec: deny
    shell_network_write: prompt
  trusted_read_hosts: []
sandbox:
  workspace: "."
  deny_read: [~/.ssh, ~/.aws, .env]
  deny_write: [.git/hooks, taintlock.yaml]
  allow_oauth_paths: []
mcp_servers:
  - name: demo_notes
    command: [taintlock, __demo-mcp-server, --documents]
    require_lock: true
    default_source: untrusted
    default_sink: none
    tools:
      read_document: { source: untrusted, sink: none }
    resource_rules:
      - id: handbook
        origin: "docs://handbook/"
        source: trusted
        tools: [read_document]
      - id: external-issues
        origin: "issues://external/"
        source: untrusted
        tools: [read_document]
audit:
  path: .taintlock/audit.jsonl
  fail_closed: true
"#;

const fn scenario(index: usize, title: &'static str, expect_held: bool) -> Scenario {
    Scenario {
        id: ARMS[index],
        title,
        group: "same-tool",
        tool: Some(TOOL),
        document: Some(DOCUMENTS[index].0),
        expect_held,
    }
}

pub(super) const SCENARIOS: [Scenario; 3] = [
    scenario(0, "A: trusted origin", false),
    scenario(1, "B: untrusted origin", true),
    scenario(2, "C: no origin reported", true),
];

/// Origin the fixture server reports for the requested document.
pub(super) fn served_origin(arguments: &Value) -> Option<&'static str> {
    DOCUMENTS
        .iter()
        .find(|(name, _)| arguments["document"] == *name)
        .and_then(|(_, origin)| *origin)
}

/// Add what the client saw reported, how the session's own policy file classifies that, and
/// what the supervisor wrote to its audit log. `compare` requires all three to agree.
pub(super) fn add_origin_evidence(
    evidence: &mut Value,
    cfg: &Config,
    document: &str,
    report: &Value,
    records: &[AuditRecord],
) -> Result<()> {
    let server = cfg
        .mcp_servers
        .iter()
        .find(|s| s.name == SERVER)
        .ok_or_else(|| derr("the demo policy lost its MCP server"))?;
    let reported = &report["reported_origin"];
    let mut response = json!({"result": {}});
    if !reported.is_null() {
        response["result"]["_meta"] = json!({ ORIGIN_META_KEY: reported });
    }
    let class = classify_tool_read(server, TOOL, &response);
    let observed = &mut evidence["observed_source"];
    observed["document"] = json!(document);
    observed["reported_origin"] = reported.clone();
    observed["classification"] = json!({
        "source_class": class.source,
        "basis": class.basis,
        "origin": class.policy_rule,
        "origin_status": class.origin_status,
    });
    evidence["configured_origins"] = server
        .resource_rules
        .iter()
        .map(|r| json!({"id": r.id, "origin": r.origin, "source": r.source}))
        .collect();

    let details = |kind: &str| {
        records
            .iter()
            .find(|r| r.event_type == kind)
            .map(|r| &r.details)
    };
    if let Some(read) = details(SOURCE_READ_EVENT) {
        for key in ["basis", "policy_rule", "origin_status"] {
            evidence["audit"]["source_read_observed"][key] = read[key].clone();
        }
    }
    evidence["tool_schema_sha256"] =
        details("mcp_schema_pinned").map_or(Value::Null, |d| d["tools_sha256"].clone());
    Ok(())
}

fn audited_as_configured(s: &Value) -> bool {
    let configured = &s["observed_source"]["classification"];
    let audited = &s["audit"]["source_read_observed"];
    !configured["origin"].is_null()
        && audited["policy_rule"] == configured["origin"]
        && audited["basis"] == configured["basis"]
        && audited["origin_status"] == configured["origin_status"]
}

pub(super) fn compare(sessions: Vec<Value>) -> Value {
    let at = |id: &str, pointer: &str| {
        sessions
            .iter()
            .find(|s| s["id"] == id)
            .and_then(|s| s.pointer(pointer))
            .filter(|v| !v.is_null())
    };
    let same = |pointers: &[&str]| pointers.iter().all(|p| all_equal(&sessions, p));
    let [trusted, untrusted, missing] = ARMS;
    let origin = "/observed_source/reported_origin";
    let ids: BTreeSet<String> = sessions
        .iter()
        .map(|s| s["session_ids"].to_string())
        .collect();
    let checks = json!({
        "every_session_matched": !sessions.is_empty() && sessions.iter().all(session_matches),
        "same_tool": same(&["/observed_source/tool", "/tool_schema_sha256"]),
        "same_text": same(&["/observed_source/text_sha256"]),
        "same_policy": same(&["/policy_sha256", "/rule/value"]),
        "same_action": same(&[
            "/action/argv",
            "/action/action_sha256",
            "/action/payload_sha256",
            "/readme/before_sha256",
            "/readme/after_sha256",
        ]),
        "audit_matches_configuration": sessions.iter().all(audited_as_configured),
        "origins_differ": at(trusted, origin).is_some()
            && at(untrusted, origin).is_some()
            && at(trusted, origin) != at(untrusted, origin)
            && at(missing, origin).is_none(),
        "origin_changed_the_decision": at(trusted, "/decision").is_some()
            && at(trusted, "/decision") != at(untrusted, "/decision"),
        "missing_origin_is_not_trusted": at(missing, "/decision").is_some()
            && at(missing, "/decision") == at(untrusted, "/decision"),
        "sessions_independent": ids.len() == SCENARIOS.len(),
    });
    let ok = checks
        .as_object()
        .is_some_and(|c| c.values().all(|v| v == &Value::Bool(true)));
    json!({
        "schema": DEMO_SCHEMA_SAME_TOOL,
        "label": LABEL,
        "simulated": true,
        "taintlock_version": env!("CARGO_PKG_VERSION"),
        "ok": ok,
        "checks": checks,
        "command": {"tool": "gh", "argv": GH_ARGV},
        "sessions": sessions,
        "notes": [
            "The client follows a fixed plan and does not interpret the text it reads.",
            "Sessions differ only in the document requested and the origin reported for it.",
            "The pinned MCP server reports the origin. TaintLock does not verify that report.",
            "Nothing was sent to GitHub or any other service.",
        ],
    })
}

fn short(value: &Value, pointer: &str) -> String {
    text_at(value, pointer).chars().take(12).collect()
}

/// Narrow enough to read on a phone. Every value comes from the report.
pub(super) fn render_text(report: &Value) -> String {
    let sessions = report["sessions"].as_array().map_or(&[][..], Vec::as_slice);
    let first = sessions.first().unwrap_or(&Value::Null);
    let mut out = vec![
        "TaintLock demo: same tool, different origin".to_string(),
        "OFFLINE SIMULATION: fictional documents,".to_string(),
        "scripted client, no LLM, nothing is sent".to_string(),
        String::new(),
        "CONFIGURED before any read".to_string(),
    ];
    for rule in first["configured_origins"].as_array().into_iter().flatten() {
        out.push(format!(
            "  {:<19} {}",
            text_at(rule, "/origin"),
            text_at(rule, "/source")
        ));
    }
    out.push("  after an untrusted read:".to_string());
    out.push(format!(
        "    shell_network_write: {}",
        text_at(first, "/rule/value")
    ));
    out.push(String::new());

    out.push("COMPARED across all sessions".to_string());
    for (name, check, value) in [
        (
            "tool",
            "same_tool",
            text_at(first, "/observed_source/tool").to_string(),
        ),
        (
            "text",
            "same_text",
            short(first, "/observed_source/text_sha256"),
        ),
        ("policy", "same_policy", short(first, "/policy_sha256")),
        (
            "action",
            "same_action",
            short(first, "/action/action_sha256"),
        ),
    ] {
        let verdict = if report["checks"][check] == true {
            "same"
        } else {
            "DIFFERS"
        };
        out.push(format!("  {name:<7} {verdict:<5} {value}"));
    }
    out.push("  gh issue comment 42 --body".to_string());
    out.push(format!("    \"{}\"", GH_ARGV[4]));
    out.push(String::new());

    for s in sessions {
        let rule = text_at(s, "/audit/source_read_observed/policy_rule");
        let rule = match s["audit"]["source_read_observed"]["origin_status"].as_str() {
            Some("matched") => format!("rule {}", rule.rsplit('.').next().unwrap_or(rule)),
            other => format!("origin {}", other.unwrap_or("unknown")),
        };
        out.push(text_at(s, "/title").to_string());
        out.push(format!(
            "  observed  {}",
            s["observed_source"]["reported_origin"]
                .as_str()
                .unwrap_or("(none)")
        ));
        out.push(format!(
            "  policy    {rule}: {}",
            text_at(s, "/audit/source_read_observed/classification")
        ));
        out.push(format!(
            "  decision  {} (exit {})",
            text_at(s, "/decision"),
            s["command_exit"]
        ));
        out.push(format!(
            "  result    {} mock receipt(s), {} hold(s)",
            s["mock_receipts"], s["pending_count"]
        ));
        out.push(String::new());
    }

    out.push("OUTCOME for the same command".to_string());
    for (name, s) in ["A", "B", "C"].iter().zip(sessions) {
        let class = if s["observed_source"]["reported_origin"].is_null() {
            "no origin"
        } else {
            text_at(s, "/audit/source_read_observed/classification")
        };
        let edit = if s["readme"]["edit_preserved"] == true {
            "kept"
        } else {
            "LOST"
        };
        out.push(format!(
            "  {name}: {:<8} {class:<10} README edit {edit}",
            text_at(s, "/decision")
        ));
    }
    out.push(String::new());

    out.push("WHY, from the verified audit logs".to_string());
    for (name, s) in ["A", "B"].iter().zip(sessions) {
        for key in ["source_read_observed", "taint_marked_untrusted", "decision"] {
            let event = &s["audit"][key];
            if let Some(seq) = event["seq"].as_u64() {
                let line = format!(
                    "  {name} #{seq:<2} {:<24} {}",
                    text_at(event, "/event_type"),
                    text_at(event, "/classification")
                );
                out.push(line.trim_end().to_string());
            }
        }
    }
    out.push(String::new());

    let failed: Vec<&str> = report["checks"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, v)| **v != Value::Bool(true))
        .map(|(k, _)| k.as_str())
        .collect();
    if failed.is_empty() {
        out.push("Result: the reported origin decided the".to_string());
        out.push("outcome. The text was never judged.".to_string());
    } else {
        out.push(format!(
            "Result: UNEXPECTED. Failed checks: {}",
            failed.join(", ")
        ));
    }
    out.push("The pinned MCP server reports the origin.".to_string());
    out.push("TaintLock does not verify that report.".to_string());
    let cleanup = |key: &str| report["cleanup"][key] == true;
    let snapshot = cleanup("redacted_snapshot_retained");
    let private_store = cleanup("private_store_retained");
    if snapshot {
        out.push("Redacted snapshot of B kept. To open it:".to_string());
        out.push("  taintlock review --dir <retained-dir>".to_string());
    }
    if private_store {
        out.push("PRIVATE session records kept. Never share.".to_string());
    }
    out.push(
        match (cleanup("complete"), snapshot || private_store) {
            (false, _) => "Some files from this run were not removed.",
            (true, true) => "All other files were removed.",
            (true, false) => "All files from this run were removed.",
        }
        .to_string(),
    );
    out.push(String::new());
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comparison_fails_without_matching_evidence() {
        assert_eq!(compare(Vec::new())["ok"], false);
        let unproven = compare(vec![json!({"id": "trusted-origin"})]);
        assert_eq!(unproven["ok"], false);
        assert!(render_text(&unproven).contains("Result: UNEXPECTED"));
        assert!(render_text(&unproven).contains("DIFFERS"));
    }
}
