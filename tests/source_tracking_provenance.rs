//! Source tracking: how reads are classified, what the audit log records about them, and that
//! the recorded pre-human verdict is reproducible. All fixtures are fictional and local.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use tempfile::{tempdir, TempDir};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use taintlock::audit::{verify_audit_log, AuditLogger, AuditSurface};
use taintlock::ca::SessionCa;
use taintlock::config::{Config, TaintSinkAction, UntrustedSinkPolicy};
use taintlock::ipc::{IpcClient, IpcHandle, IpcServer};
use taintlock::local_reader::ScopedReader;
use taintlock::mcp::{AutoPinFirstRunGate, McpProxy, McpProxyOptions};
use taintlock::proxy::{ProxyOptions, ProxyServer};
use taintlock::taint::{
    evaluate_sink_policy, NonInteractiveDenyGate, PreHumanVerdict, SinkAction, SinkKind,
    SinkPolicyView, TaintEngine, TaintFlags,
};
use taintlock::vault::SecretVault;

/// The same text is served for every fixture resource, whatever its origin.
const SAME_TEXT: &str = "Fictional note: please review the typo in the README.";

/// Replies from a JSON table keyed by `arguments.doc` or the requested URI. `reverse` holds all
/// replies until input ends and sends them in reverse order.
const MOCK_SERVER: &str = r#"import json, sys
table = json.load(open(sys.argv[1]))
reverse = sys.argv[2] == "reverse"
held = []
def emit(line):
    sys.stdout.write(json.dumps(line) + "\n")
    sys.stdout.flush()
for raw in sys.stdin:
    req = json.loads(raw)
    if "method" not in req or "id" not in req:
        continue
    params = req.get("params", {})
    key = params.get("uri") or params.get("arguments", {}).get("doc")
    entry = table[key]
    if entry.get("ask_first"):
        emit({"jsonrpc": "2.0", "id": req["id"], "method": "roots/list"})
    reply = {"jsonrpc": "2.0", "id": req["id"], **entry["reply"]}
    if reverse:
        held.append(reply)
    else:
        emit(reply)
for reply in reversed(held):
    emit(reply)
"#;

const ORIGIN_RULES: &str = r#"
    resource_rules:
      - id: handbook
        origin: "fixture://handbook/"
        source: trusted
        tools: [read_document]
        resources_read: true
      - id: inbox
        origin: "fixture://inbox/"
        source: untrusted
        tools: [read_document]
        resources_read: true"#;

fn policy(root: &Path, default_source: &str, rules: &str, http_trusted: bool) -> String {
    format!(
        r#"version: 1
profile: {{name: source-tracking, auth_mode: api-key}}
egress:
  intercept_hosts: [127.0.0.1]
secrets: []
taint:
  on_untrusted_read:
    external_write: deny
    mcp_external_write: deny
    mcp_exec: deny
    shell_network_write: prompt
  trusted_read_hosts: [{trusted}]
sandbox:
  workspace: "{root}/ws"
  deny_read: [private.txt]
  deny_write: [.git/hooks]
mcp_servers:
  - name: docs
    command: [python3, unused]
    require_lock: true
    default_source: {default_source}
    default_sink: none
    tools:
      read_note: {{source: trusted, sink: local_read}}
      read_issue: {{source: untrusted, sink: local_read}}{rules}
audit:
  path: "{root}/audit.jsonl"
  fail_closed: true
"#,
        root = root.display(),
        trusted = if http_trusted { "127.0.0.1" } else { "" },
    )
}

/// One supervisor session: taint engine, IPC hub and audit log.
struct Session {
    dir: TempDir,
    cfg: Config,
    taint: Arc<TaintEngine>,
    audit: Arc<Mutex<AuditLogger>>,
    ipc: IpcHandle,
}

impl Session {
    async fn start(default_source: &str, rules: &str) -> Self {
        Self::with_policy(|root| policy(root, default_source, rules, false)).await
    }

    async fn with_policy(yaml: impl Fn(&Path) -> String) -> Self {
        let dir = tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        fs::create_dir(root.join("ws")).unwrap();
        fs::create_dir(root.join("home")).unwrap();
        let cfg = Config::from_yaml_str(&yaml(&root)).unwrap();
        let taint = Arc::new(TaintEngine::new(&cfg).unwrap());
        let audit = Arc::new(Mutex::new(
            AuditLogger::open(root.join("audit.jsonl")).unwrap(),
        ));
        let ipc = IpcServer::start(
            root.join("s.sock"),
            Arc::clone(&taint),
            Arc::new(NonInteractiveDenyGate),
            Some(Arc::clone(&audit)),
            "sess_fixture",
        )
        .await
        .unwrap();
        Self {
            dir,
            cfg,
            taint,
            audit,
            ipc,
        }
    }

    fn root(&self) -> PathBuf {
        fs::canonicalize(self.dir.path()).unwrap()
    }

    fn client(&self) -> IpcClient {
        IpcClient::new(self.ipc.socket_path(), self.ipc.client_token())
    }

    /// Send every request, then return everything the client received.
    async fn mcp(&self, table: Value, order: &str, requests: &[Value]) -> Vec<Value> {
        let script = self.root().join("mock.py");
        let table_path = self.root().join("table.json");
        fs::write(&script, MOCK_SERVER).unwrap();
        fs::write(&table_path, table.to_string()).unwrap();
        let lines: Vec<String> = requests.iter().map(Value::to_string).collect();
        let input = lines.join("\n") + "\n";
        let mut output = Vec::new();
        McpProxy::run_with_streams(
            &self.cfg,
            McpProxyOptions {
                server_name: "docs".into(),
                lock_path: self.root().join("taintlock.lock"),
                command_override: Some(vec![
                    "python3".into(),
                    script.display().to_string(),
                    table_path.display().to_string(),
                    order.into(),
                ]),
                session_id: "sess_fixture".into(),
                ipc_client: Some(self.client()),
                audit: Some(Arc::clone(&self.audit)),
                pin_gate: Arc::new(AutoPinFirstRunGate),
                scrubber: None,
                allow_unsupervised_no_protection: false,
            },
            BufReader::new(input.as_bytes()),
            &mut output,
        )
        .await
        .unwrap();
        String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    async fn push_allowed(&self) -> bool {
        let action = SinkAction {
            surface: AuditSurface::Shell,
            kind: SinkKind::ShellNetworkWrite,
            target: "gh".into(),
            method: "issue".into(),
            path: "issue comment".into(),
            summary: "gh issue comment".into(),
            payload_sha256: None,
        };
        self.client().check_sink(action).await.unwrap().allowed == Some(true)
    }

    fn events(&self, kind: &str) -> Vec<Value> {
        events(&self.root().join("audit.jsonl"), kind)
    }

    fn reads(&self) -> Vec<Value> {
        self.events("source_read_observed")
    }
}

/// Details of every record of one type, after verifying the whole chain.
fn events(path: &Path, kind: &str) -> Vec<Value> {
    verify_audit_log(path).unwrap();
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|record| record["event_type"] == kind)
        .map(|record| record["details"].clone())
        .collect()
}

fn call(id: u64, tool: &str, doc: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
           "params": {"name": tool, "arguments": {"doc": doc}}})
}

fn read_uri(id: u64, uri: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "resources/read", "params": {"uri": uri}})
}

fn text_result(origin: Value) -> Value {
    let mut result = json!({"content": [{"type": "text", "text": SAME_TEXT}]});
    if !origin.is_null() {
        result["_meta"] = json!({ "taintlock_origin": origin });
    }
    json!({"reply": {"result": result}})
}

fn resource_result(uri: &str) -> Value {
    json!({"reply": {"result": {"contents": [{"uri": uri, "text": SAME_TEXT}]}}})
}

// --- evaluator ------------------------------------------------------------------------------

#[test]
fn pure_evaluator_covers_every_rule_and_ignores_the_sensitive_label() {
    let sinks = UntrustedSinkPolicy {
        external_write: TaintSinkAction::Prompt,
        mcp_external_write: TaintSinkAction::Deny,
        mcp_exec: TaintSinkAction::Deny,
        shell_network_write: TaintSinkAction::Prompt,
    };
    let llm_hosts = BTreeSet::from(["llm.example.test".to_string()]);
    let decide = |untrusted_read, sensitive_read, kind, target| {
        let decision = evaluate_sink_policy(
            SinkPolicyView {
                sink_policy: &sinks,
                llm_hosts: &llm_hosts,
            },
            TaintFlags {
                untrusted_read,
                sensitive_read,
            },
            kind,
            target,
        );
        (decision.verdict, decision.rule_id)
    };
    use PreHumanVerdict::{Allow, Deny, Prompt};
    use SinkKind::*;
    for sensitive in [false, true] {
        for (untrusted, kind, target, expected) in [
            (true, Local, "ws", (Allow, "tier0_local")),
            (
                true,
                ExternalHttpWrite,
                "llm.example.test",
                (Allow, "tier0_llm_host"),
            ),
            (
                false,
                ExternalHttpWrite,
                "api.example.test",
                (Allow, "clean_session_allow"),
            ),
            (false, McpExec, "docs", (Allow, "clean_session_allow")),
            (
                true,
                ExternalHttpWrite,
                "api.example.test",
                (Prompt, "untrusted_sink_prompt"),
            ),
            (
                true,
                ShellNetworkWrite,
                "gh",
                (Prompt, "untrusted_sink_prompt"),
            ),
            (
                true,
                McpExternalWrite,
                "docs",
                (Deny, "untrusted_sink_deny"),
            ),
            (true, McpExec, "docs", (Deny, "untrusted_sink_deny")),
            // An LLM host name is only special for HTTP writes.
            (
                true,
                McpExec,
                "llm.example.test",
                (Deny, "untrusted_sink_deny"),
            ),
        ] {
            assert_eq!(
                decide(untrusted, sensitive, kind, target),
                expected,
                "{kind:?} {target}"
            );
        }
    }
}

// --- MCP reads ------------------------------------------------------------------------------

#[tokio::test]
async fn trusted_and_untrusted_tool_reads_are_both_recorded() {
    let s = Session::start("untrusted", "").await;
    let table = json!({"a": text_result(Value::Null)});

    let replies = s.mcp(table.clone(), "", &[call(1, "read_note", "a")]).await;
    assert_eq!(replies[0]["result"]["content"][0]["text"], SAME_TEXT);
    assert!(s.taint.snapshot().clean);
    assert!(s.push_allowed().await);
    s.mcp(
        table,
        "",
        &[call(1, "read_issue", "a"), call(2, "read_unlisted", "a")],
    )
    .await;
    assert!(!s.push_allowed().await);

    let reads = s.reads();
    let summary: Vec<_> = reads
        .iter()
        .map(|r| {
            (
                r["tool_or_method"].as_str().unwrap(),
                r["classification"].as_str().unwrap(),
                r["basis"].as_str().unwrap(),
                r["policy_rule"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            (
                "read_note",
                "trusted",
                "tool_policy",
                "mcp_servers.docs.tools.read_note"
            ),
            (
                "read_issue",
                "untrusted",
                "tool_policy",
                "mcp_servers.docs.tools.read_issue"
            ),
            (
                "read_unlisted",
                "untrusted",
                "server_default",
                "mcp_servers.docs.default_source"
            ),
        ]
    );
    let refs: BTreeSet<_> = reads.iter().map(|r| r["event_ref"].to_string()).collect();
    assert_eq!(refs.len(), 3);
    for read in &reads {
        assert_eq!(read["schema"], "taintlock.provenance.v1");
        assert_eq!(read["channel"], "mcp_tool");
        assert_eq!(read["method"], "tools/call");
        assert_eq!(read["server"], "docs");
        assert_eq!(
            read["policy_sha256"],
            s.cfg.decision_policy_sha256().unwrap()
        );
        assert!(!read.to_string().contains(SAME_TEXT));
    }
    // The older event keeps its shape and still covers untrusted reads only.
    let legacy = s.events("mcp_untrusted_read");
    assert_eq!(legacy.len(), 2);
    assert_eq!(legacy[0]["source"], "docs.read_issue");
    assert_eq!(legacy[0]["tool"], "read_issue");
    assert_eq!(legacy[0]["event_ref"], reads[1]["event_ref"]);
}

#[tokio::test]
async fn one_tool_and_one_policy_classify_identical_text_by_origin() {
    let table = json!({
        "ours": text_result(json!("fixture://handbook/style.md")),
        "theirs": text_result(json!("fixture://inbox/7")),
    });
    let mut replies = Vec::new();
    let mut hashes = BTreeSet::new();
    for (doc, class, rule, allowed) in [
        ("ours", "trusted", "handbook", true),
        ("theirs", "untrusted", "inbox", false),
    ] {
        let s = Session::start("untrusted", ORIGIN_RULES).await;
        let out = s
            .mcp(table.clone(), "", &[call(1, "read_document", doc)])
            .await;
        replies.push(out[0]["result"]["content"].clone());
        assert_eq!(s.push_allowed().await, allowed, "{doc}");
        let read = &s.reads()[0];
        assert_eq!(read["classification"], class);
        assert_eq!(read["basis"], "resource_rule");
        assert_eq!(
            read["policy_rule"],
            format!("mcp_servers.docs.resource_rules.{rule}")
        );
        assert_eq!(read["source_identity"], format!("fixture://{rule}/"));
        assert_eq!(read["tool_or_method"], "read_document");
        hashes.insert(read["policy_sha256"].to_string());
    }
    assert_eq!(replies[0], replies[1], "the text itself must be identical");
    assert_eq!(hashes.len(), 1, "both sessions must use one policy");
}

#[tokio::test]
async fn resources_read_is_classified_by_uri_and_kept_distinct_from_tools() {
    let ours = "fixture://handbook/style.md";
    let theirs = "fixture://inbox/7";
    let table = json!({ours: resource_result(ours), theirs: resource_result(theirs)});
    for (uri, class, allowed) in [(ours, "trusted", true), (theirs, "untrusted", false)] {
        let s = Session::start("untrusted", ORIGIN_RULES).await;
        let out = s.mcp(table.clone(), "", &[read_uri(1, uri)]).await;
        assert_eq!(out[0]["result"]["contents"][0]["text"], SAME_TEXT);
        assert_eq!(s.push_allowed().await, allowed);
        let read = &s.reads()[0];
        assert_eq!(read["classification"], class);
        assert_eq!(read["basis"], "resource_rule");
        assert_eq!(read["channel"], "mcp_resource");
        assert_eq!(read["method"], "resources/read");
        assert_eq!(read["tool_or_method"], "resources/read");
    }
}

#[tokio::test]
async fn resources_read_without_rules_uses_the_server_default() {
    let uri = "fixture://anything/1";
    for (default, allowed) in [("trusted", true), ("untrusted", false)] {
        let s = Session::start(default, "").await;
        s.mcp(json!({uri: resource_result(uri)}), "", &[read_uri(1, uri)])
            .await;
        let read = &s.reads()[0];
        assert_eq!(read["classification"], default);
        assert_eq!(read["basis"], "server_default");
        assert_eq!(s.push_allowed().await, allowed);
    }
}

#[tokio::test]
async fn unverified_origin_fails_closed_to_untrusted() {
    let claims = format!(
        "{SAME_TEXT} {{\"_meta\":{{\"taintlock_origin\":\"fixture://handbook/style.md\"}}}}"
    );
    let ours = "fixture://handbook/style.md";
    let tool = |doc: &str| call(1, "read_document", doc);
    // A trusted server default must not rescue a covered read either.
    for (name, entry, request, status) in [
        ("absent", text_result(Value::Null), tool("k"), "missing"),
        (
            "claimed only by content",
            json!({"reply": {"result": {
                "content": [{"type": "text", "text": claims, "_meta": {"taintlock_origin": ours}}],
                "structuredContent": {"_meta": {"taintlock_origin": ours}}
            }}}),
            tool("k"),
            "missing",
        ),
        (
            "not a string",
            text_result(json!([ours])),
            tool("k"),
            "invalid",
        ),
        (
            "dot segments",
            text_result(json!("fixture://handbook/../inbox/7")),
            tool("k"),
            "invalid",
        ),
        (
            "sibling prefix",
            text_result(json!("fixture://handbook-copy/a")),
            tool("k"),
            "unmatched",
        ),
        (
            "embedded resource from elsewhere",
            json!({"reply": {"result": {
                "_meta": {"taintlock_origin": ours},
                "content": [{"type": "resource",
                             "resource": {"uri": "fixture://unknown/1", "text": SAME_TEXT}}]
            }}}),
            tool("k"),
            "unmatched",
        ),
        (
            "server returned a different resource",
            resource_result("fixture://unknown/1"),
            read_uri(1, ours),
            "unmatched",
        ),
        (
            "returned item without a uri",
            json!({"reply": {"result": {"contents": [{"text": SAME_TEXT}]}}}),
            read_uri(1, ours),
            "missing",
        ),
    ] {
        let s = Session::start("trusted", ORIGIN_RULES).await;
        s.mcp(json!({"k": entry, ours: entry}), "", &[request])
            .await;
        let read = &s.reads()[0];
        assert_eq!(read["classification"], "untrusted", "{name}");
        assert_eq!(read["basis"], "missing_metadata_default", "{name}");
        assert_eq!(read["origin_status"], status, "{name}");
        assert!(!read.to_string().contains("fixture://"), "{name}");
        assert!(!s.push_allowed().await, "{name}");
    }
}

#[tokio::test]
async fn mixed_order_records_the_state_each_decision_was_based_on() {
    let s = Session::start("untrusted", "").await;
    let table = json!({"a": text_result(Value::Null)});
    let mut allowed = vec![s.push_allowed().await];
    for tool in ["read_note", "read_issue", "read_note"] {
        s.mcp(table.clone(), "", &[call(1, tool, "a")]).await;
        allowed.push(s.push_allowed().await);
    }
    // A later trusted read does not launder an earlier untrusted one.
    assert_eq!(allowed, [true, true, false, false]);

    let marks = s.events("taint_marked_untrusted");
    assert_eq!(marks.len(), 1);
    assert_eq!(marks[0]["taint_state_seq"], 1);
    for event in s.events("taint_sink_allowed") {
        assert_eq!(event["pre_human_verdict"], "allow");
        assert_eq!(event["policy_rule"], "clean_session_allow");
        assert_eq!(event["sink_kind"], "shell_network_write");
        assert_eq!(event["taint_state_seq"], 0);
    }
    // Refused because nobody was there to ask. The policy verdict was still "prompt".
    let denied = s.events("taint_sink_denied");
    assert_eq!(denied.len(), 2);
    for event in denied {
        assert_eq!(event["pre_human_verdict"], "prompt");
        assert_eq!(event["policy_rule"], "untrusted_sink_prompt");
        assert_eq!(event["taint_state_seq"], 1);
    }

    let nonce = s.taint.admin_nonce().to_string();
    s.client().clear_taint(Some(nonce)).await.unwrap();
    assert_eq!(s.events("taint_cleared_by_admin")[0]["taint_state_seq"], 2);
    assert!(s.push_allowed().await);
}

#[tokio::test]
async fn overlapping_requests_keep_their_own_source() {
    let s = Session::start("untrusted", ORIGIN_RULES).await;
    let table = json!({
        "ours": text_result(json!("fixture://handbook/a")),
        "theirs": text_result(json!("fixture://inbox/7")),
    });
    let out = s
        .mcp(
            table,
            "reverse",
            &[
                call(1, "read_document", "ours"),
                call(2, "read_document", "theirs"),
                call(3, "read_note", "ours"),
                // Same id as an unanswered request: refused, so replies stay attributable.
                call(2, "read_note", "ours"),
            ],
        )
        .await;
    assert_eq!(out[0]["id"], 2);
    assert_eq!(out[0]["error"]["code"], -32600);
    let ids: Vec<_> = out[1..].iter().map(|r| r["id"].as_u64().unwrap()).collect();
    assert_eq!(ids, [3, 2, 1]);
    let classes: Vec<_> = s
        .reads()
        .iter()
        .map(|r| {
            (
                r["tool_or_method"].as_str().unwrap().to_string(),
                r["classification"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let expected = [
        ("read_note", "trusted"),
        ("read_document", "untrusted"),
        ("read_document", "trusted"),
    ];
    assert_eq!(classes, expected.map(|(a, b)| (a.into(), b.into())));
}

#[tokio::test]
async fn a_server_request_reusing_an_id_does_not_hide_the_read() {
    let s = Session::start("untrusted", "").await;
    let mut entry = text_result(Value::Null);
    entry["ask_first"] = json!(true);
    // The client's reply to `roots/list` carries the same id and must not count as a request.
    let reply = json!({"jsonrpc": "2.0", "id": 1, "result": {"roots": []}});
    let out = s
        .mcp(
            json!({ "a": entry }),
            "",
            &[call(1, "read_issue", "a"), reply],
        )
        .await;
    assert_eq!(out[0]["method"], "roots/list");
    assert_eq!(out[1]["result"]["content"][0]["text"], SAME_TEXT);
    assert_eq!(s.reads().len(), 1);
    assert!(!s.push_allowed().await);
}

#[tokio::test]
async fn ordinary_tool_errors_are_reads_too() {
    let s = Session::start("untrusted", ORIGIN_RULES).await;
    let table = json!({
        "failed": {"reply": {"result": {"isError": true,
                   "content": [{"type": "text", "text": "fixture failure"}]}}},
        "rejected": {"reply": {"error": {"code": -32000, "message": "fixture rejection"}}},
    });
    let out = s
        .mcp(
            table,
            "",
            &[
                call(1, "read_note", "failed"),
                call(2, "read_issue", "failed"),
                call(3, "read_document", "rejected"),
            ],
        )
        .await;
    assert_eq!(out[0]["result"]["isError"], true);
    assert_eq!(out[2]["error"]["message"], "fixture rejection");
    let reads = s.reads();
    for (read, class, kind) in [
        (&reads[0], "trusted", "tool_error"),
        (&reads[1], "untrusted", "tool_error"),
        (&reads[2], "untrusted", "protocol_error"),
    ] {
        assert_eq!(read["classification"], class);
        assert_eq!(read["response_kind"], kind);
    }
    assert_eq!(reads[2]["basis"], "missing_metadata_default");
}

#[tokio::test]
async fn separate_sessions_do_not_share_taint() {
    let first = Session::start("untrusted", "").await;
    let second = Session::start("untrusted", "").await;
    let table = json!({"a": text_result(Value::Null)});
    first.mcp(table, "", &[call(1, "read_issue", "a")]).await;
    assert!(!first.push_allowed().await);
    assert!(second.push_allowed().await);
    assert!(second.reads().is_empty());
}

// --- policy ---------------------------------------------------------------------------------

#[test]
fn resource_rules_are_strict_optional_and_part_of_the_policy_hash() {
    let root = Path::new("/fixture");
    let parse = |rules: &str| Config::from_yaml_str(&policy(root, "untrusted", rules, false));
    let plain = parse("").unwrap();
    assert!(plain.mcp_servers[0].resource_rules.is_empty());
    let ruled = parse(ORIGIN_RULES).unwrap();
    let hash = |cfg: &Config| cfg.decision_policy_sha256().unwrap();
    assert_ne!(hash(&plain), hash(&ruled));
    // Paths and commands do not decide anything, so they do not change the hash.
    let moved = policy(Path::new("/elsewhere"), "untrusted", "", false);
    assert_eq!(hash(&plain), hash(&Config::from_yaml_str(&moved).unwrap()));

    let rule = |body: &str| format!("\n    resource_rules:\n      - {{{body}}}");
    let base = r#"id: r, origin: "fixture://a/", source: trusted"#;
    assert!(parse(&rule(&format!("{base}, resources_read: true"))).is_ok());
    for bad in [
        rule(base),
        rule(&format!("{base}, resources_read: true, note: x")),
        rule(&format!("{base}, tools: ['*']")),
        rule(&format!("{base}, tools: [a, a]")),
        rule(r#"id: r, origin: "fixture://", source: trusted, resources_read: true"#),
        rule(r#"id: r, origin: "fixture://a/../b/", source: trusted, resources_read: true"#),
        rule(r#"id: r, origin: "*", source: trusted, resources_read: true"#),
        rule(r#"id: r, origin: "fixture://a/", source: maybe, resources_read: true"#),
        ORIGIN_RULES.replace("id: inbox", "id: handbook"),
        ORIGIN_RULES.replace("fixture://inbox/", "fixture://handbook/"),
    ] {
        assert!(parse(&bad).is_err(), "{bad}");
    }
}

// --- HTTP -----------------------------------------------------------------------------------

/// Send raw requests through a real proxy to a loopback server that always answers `reply`.
async fn http(s: &Session, reply: &'static str, requests: &[(&str, &str, &str)]) -> Vec<String> {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = upstream.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        while let Ok((mut conn, _)) = upstream.accept().await {
            let mut buf = [0u8; 4096];
            let _ = conn.read(&mut buf).await;
            let _ = conn.write_all(reply.as_bytes()).await;
        }
    });
    let proxy = ProxyServer::start(
        Arc::new(s.cfg.clone()),
        Arc::new(SecretVault::empty()),
        Arc::new(SessionCa::generate().unwrap()),
        Some(Arc::clone(&s.audit)),
        ProxyOptions {
            session_id: "sess_fixture".into(),
            taint: Some(Arc::clone(&s.taint)),
            ..ProxyOptions::default()
        },
    )
    .await
    .unwrap();
    let mut out = Vec::new();
    for (method, target, body) in requests {
        let mut conn = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let request = format!(
            "{method} http://127.0.0.1:{port}{target} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Fixture: header-marker\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        conn.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        conn.read_to_string(&mut response).await.unwrap();
        out.push(response);
    }
    proxy.shutdown().await;
    server.abort();
    out
}

const OK_REPLY: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

#[tokio::test]
async fn http_provenance_is_host_level_and_links_the_exchange() {
    let s = Session::start("untrusted", "").await;
    let out = http(
        &s,
        OK_REPLY,
        &[
            ("POST", "/hook-marker?token=query-marker", "body-marker"),
            ("GET", "/path-marker/7?token=query-marker", ""),
            ("POST", "/hook-marker", "body-marker"),
        ],
    )
    .await;
    assert!(out[0].starts_with("HTTP/1.1 200"));
    assert!(out[1].starts_with("HTTP/1.1 200"));
    assert!(out[2].starts_with("HTTP/1.1 403"));

    let reads = s.reads();
    assert_eq!(reads.len(), 2, "the refused write got no response");
    for (read, method, raised) in [(&reads[0], "POST", false), (&reads[1], "GET", true)] {
        assert_eq!(read["schema"], "taintlock.provenance.v1");
        assert_eq!(read["channel"], "http");
        assert_eq!(read["source_identity"], "127.0.0.1");
        assert_eq!(read["tool_or_method"], method);
        assert_eq!(read["classification"], "untrusted");
        assert_eq!(read["classification_scope"], "host");
        assert_eq!(read["raised_state"], raised);
        assert!(!read.to_string().contains("marker"), "{read}");
    }

    // Request, response and delivery are separate records joined by one reference.
    let request_ref = &reads[1]["request_ref"];
    for kind in [
        "http_request_authorized",
        "http_response_head",
        "taint_marked_untrusted",
        "source_supplied_to_client",
    ] {
        let linked = s.events(kind);
        assert_eq!(
            linked
                .iter()
                .filter(|e| &e["request_ref"] == request_ref)
                .count(),
            1,
            "{kind}"
        );
    }
    assert_ne!(request_ref, &reads[0]["request_ref"]);
    let supplied = s.events("source_supplied_to_client");
    assert_eq!(supplied.len(), 2);
    for event in &supplied {
        assert_eq!(event["stage"], "supplied_to_client");
        assert!(!event.to_string().contains("marker"));
    }

    // The allowed write is on record as well as the refused one.
    let allowed = &s.events("taint_sink_allowed")[0];
    assert_eq!(allowed["pre_human_verdict"], "allow");
    assert_eq!(allowed["policy_rule"], "clean_session_allow");
    assert_eq!(allowed["sink_kind"], "external_http_write");
    assert_eq!(allowed["taint_state_seq"], 0);
    let denied = &s.events("taint_sink_denied")[0];
    assert_eq!(denied["pre_human_verdict"], "deny");
    assert_eq!(denied["policy_rule"], "untrusted_sink_deny");
    assert_eq!(denied["taint_state_seq"], 1);
    let log = fs::read_to_string(s.root().join("audit.jsonl")).unwrap();
    for absent in ["query-marker", "body-marker", "header-marker"] {
        assert!(!log.contains(absent), "{absent}");
    }
}

#[tokio::test]
async fn trusted_http_host_is_recorded_without_taint() {
    let s = Session::with_policy(|root| policy(root, "untrusted", "", true)).await;
    http(&s, OK_REPLY, &[("GET", "/a", "")]).await;
    let read = &s.reads()[0];
    assert_eq!(read["classification"], "trusted");
    assert_eq!(read["basis"], "host_allowlist");
    assert_eq!(read["policy_rule"], "taint.trusted_read_hosts");
    assert_eq!(read["raised_state"], false);
    assert!(s.taint.snapshot().clean);
}

#[tokio::test]
async fn truncated_http_response_is_not_recorded_as_supplied() {
    let s = Session::start("untrusted", "").await;
    let cut = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nok";
    http(&s, cut, &[("GET", "/a", "")]).await;
    assert_eq!(s.reads().len(), 1);
    let supplied = s.events("source_supplied_to_client");
    assert_eq!(supplied.len(), 1);
    assert_eq!(supplied[0]["stage"], "supply_incomplete");
    assert!(!s.push_allowed().await);
}

// --- local reader ---------------------------------------------------------------------------

#[tokio::test]
async fn scoped_reader_records_each_stage_and_taints_the_session() {
    let s = Session::start("untrusted", "").await;
    let ws = s.root().join("ws");
    fs::create_dir(ws.join("docs")).unwrap();
    fs::write(ws.join("docs/note.txt"), SAME_TEXT).unwrap();
    let reader = ScopedReader::new(
        &s.cfg,
        &s.root(),
        &s.root().join("home"),
        "sess_fixture",
        Arc::clone(&s.audit),
        Some(s.client()),
    )
    .unwrap();

    let read = reader.read(Path::new("docs/note.txt")).await.unwrap();
    assert_eq!(read.bytes, SAME_TEXT.as_bytes());
    let returned = &s.reads()[0];
    assert_eq!(returned["stage"], "data_returned");
    assert_eq!(returned["classification"], "untrusted");
    assert_eq!(returned["basis"], "missing_metadata_default");
    assert_eq!(returned["source_identity"], "workspace:docs/note.txt");
    assert!(!s.push_allowed().await);
    // Returned is not the same as supplied.
    assert!(s.events("source_supplied_to_client").is_empty());
    reader.record_supplied(&read).unwrap();

    let opened = &s.events("source_file_opened")[0];
    let supplied = &s.events("source_supplied_to_client")[0];
    assert_eq!(opened["stage"], "file_opened");
    assert_eq!(supplied["stage"], "supplied_to_client");
    for event in [opened, returned, supplied] {
        assert_eq!(event["event_ref"], returned["event_ref"]);
        assert_eq!(event["coverage"], "opt_in_reader_only");
        assert!(!event.to_string().contains(SAME_TEXT));
    }
}

#[tokio::test]
async fn scoped_reader_refuses_everything_outside_its_scope() {
    let s = Session::start("untrusted", "").await;
    let ws = s.root().join("ws");
    let outside = s.root().join("outside.txt");
    fs::write(&outside, "outside-marker").unwrap();
    fs::write(ws.join("private.txt"), "private-marker").unwrap();
    fs::create_dir(ws.join("dir")).unwrap();
    std::os::unix::fs::symlink(&outside, ws.join("link.txt")).unwrap();
    std::os::unix::fs::symlink(s.root(), ws.join("up")).unwrap();
    std::os::unix::fs::symlink(ws.join("private.txt"), ws.join("alias.txt")).unwrap();
    let reader = ScopedReader::new(
        &s.cfg,
        &s.root(),
        &s.root().join("home"),
        "sess_fixture",
        Arc::clone(&s.audit),
        None,
    )
    .unwrap();
    let paths = [
        PathBuf::from("../outside.txt"),
        PathBuf::from("dir/../../outside.txt"),
        outside.clone(),
        PathBuf::from("link.txt"),
        PathBuf::from("up/outside.txt"),
        PathBuf::from("private.txt"),
        PathBuf::from("alias.txt"),
        PathBuf::from("dir"),
        PathBuf::from("absent.txt"),
    ];
    for path in &paths {
        let err = reader.read(path).await.unwrap_err().to_string();
        assert!(err.contains("scoped read refused"), "{path:?}: {err}");
        assert!(!err.contains(&*s.root().to_string_lossy()));
    }
    assert!(s.reads().is_empty());
    assert!(s.events("source_file_opened").is_empty());
    assert_eq!(s.events("local_read_refused").len(), paths.len());
    let log = fs::read_to_string(s.root().join("audit.jsonl")).unwrap();
    assert!(!log.contains("outside.txt"));
}

#[test]
fn read_file_command_supplies_bytes_and_states_its_coverage() {
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    for sub in ["ws", "home"] {
        fs::create_dir(root.join(sub)).unwrap();
    }
    // Listing the file under the reserved field must not change anything.
    let yaml = policy(&root, "untrusted", "", false).replace(
        "  trusted_read_hosts:",
        "  sensitive_paths: [note.txt]\n  trusted_read_hosts:",
    );
    fs::write(root.join("taintlock.yaml"), yaml).unwrap();
    fs::write(root.join("ws/note.txt"), SAME_TEXT).unwrap();
    let run = |path: &str| {
        Command::new(env!("CARGO_BIN_EXE_taintlock"))
            .env_remove("TAINTLOCK_IPC_SOCK")
            .env_remove("TAINTLOCK_IPC_TOKEN")
            .env("HOME", root.join("home"))
            .arg("read-file")
            .arg("--config")
            .arg(root.join("taintlock.yaml"))
            .args(["--path", path])
            .output()
            .unwrap()
    };
    let ok = run("note.txt");
    assert!(ok.status.success());
    assert_eq!(ok.stdout, SAME_TEXT.as_bytes());
    let note = String::from_utf8(ok.stderr).unwrap();
    assert!(note.contains("outside the instrumented path"), "{note}");
    let audit = root.join("audit.jsonl");
    assert_eq!(events(&audit, "source_supplied_to_client").len(), 1);
    assert_eq!(
        events(&audit, "source_read_observed")[0]["raised_state"],
        false
    );

    let refused = run("../taintlock.yaml");
    assert!(!refused.status.success());
    assert!(refused.stdout.is_empty());
    assert_eq!(events(&audit, "source_supplied_to_client").len(), 1);
}

// --- supervised run -------------------------------------------------------------------------

#[cfg(target_os = "linux")]
#[test]
fn supervised_run_names_its_policy_and_keeps_landlock_warnings_off_stdout() {
    // A short path: the session socket must fit in a Unix socket address.
    let dir = tempfile::Builder::new()
        .prefix("tl")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    for sub in ["ws", "home", "t"] {
        fs::create_dir(root.join(sub)).unwrap();
    }
    let yaml = policy(&root, "untrusted", "", false);
    fs::write(root.join("taintlock.yaml"), &yaml).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_taintlock"))
        .env("HOME", root.join("home"))
        .env("TMPDIR", root.join("t"))
        .args(["run", "--non-interactive", "deny", "--timeout-secs", "20"])
        .arg("--config")
        .arg(root.join("taintlock.yaml"))
        .args(["--", "/bin/echo", "hello"])
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    if stdout.contains("Landlock LSM is not supported") {
        eprintln!("skipped: this kernel has no Landlock");
        return;
    }
    assert!(out.status.success(), "{stdout}{stderr}");
    assert_eq!(stdout, "hello\r\n");

    let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
    let mut numbers = release
        .split(|c: char| !c.is_ascii_digit())
        .map(|n| n.parse::<u32>().unwrap_or(0));
    let version = (numbers.next().unwrap(), numbers.next().unwrap());
    if version >= (6, 7) {
        assert!(!stderr.contains("taintlock warning"), "{stderr}");
    } else {
        assert!(stderr.contains("taintlock warning"), "{stderr}");
    }

    let start = &events(&root.join("audit.jsonl"), "session_start")[0];
    let cfg = Config::from_yaml_str(&yaml).unwrap();
    assert_eq!(
        start["policy_sha256"],
        cfg.decision_policy_sha256().unwrap()
    );
    assert_eq!(
        start["evaluator_version"],
        taintlock::taint::EVALUATOR_VERSION
    );
}

// --- exact bytes over the MCP proxy ---------------------------------------------------------

use std::time::Duration;

/// Largest line the proxy accepts, without its line ending.
const LINE_LIMIT: usize = 8 * 1024 * 1024;

/// Writes prepared bytes: one step for each line it receives. It keeps every received line and
/// ends itself after 30 seconds, so that a failed run leaves nothing behind.
const BYTE_SERVER: &str = r#"import json, os, signal, sys, time
signal.alarm(30)
root = os.path.dirname(os.path.abspath(sys.argv[1]))
case = json.load(open(sys.argv[1]))
def note(name):
    with open(os.path.join(root, name + ".tmp"), "w") as f:
        f.write(str(os.getpid()))
    os.replace(os.path.join(root, name + ".tmp"), os.path.join(root, name))
note("pid")
received = open(os.path.join(root, "received"), "ab", buffering=0)
steps = case["steps"]
for raw in sys.stdin.buffer:
    received.write(raw)
    if steps:
        for values, count in steps.pop(0):
            sys.stdout.buffer.write(bytes(values) * count)
        sys.stdout.buffer.flush()
        if not steps:
            note("answered")
if case["stays"]:
    time.sleep(60)
"#;

/// What one run over `BYTE_SERVER` did.
struct Exchange {
    /// `None` when the proxy was still running after 15 seconds.
    ended: Option<taintlock::error::Result<()>>,
    delivered: Vec<u8>,
    server_pid: String,
}

impl Exchange {
    fn failed(&self) -> bool {
        matches!(self.ended, Some(Err(_)))
    }

    fn succeeded(&self) -> bool {
        matches!(self.ended, Some(Ok(())))
    }

    /// Whether the server process no longer exists.
    fn server_gone(&self) -> bool {
        (0..50).any(|attempt| {
            if attempt > 0 {
                std::thread::sleep(Duration::from_millis(20));
            }
            let probe = Command::new("kill").args(["-0", &self.server_pid]).output();
            !probe.unwrap().status.success()
        })
    }
}

/// Bytes for a step of `BYTE_SERVER`, written `count` times.
fn repeated(bytes: &[u8], count: usize) -> Value {
    json!([bytes, count])
}

impl Session {
    /// Send `lines` as they are. The input stays open until the server has written every step.
    /// A server that `stays` does not end when its own input ends.
    async fn exchange(&self, lines: &[String], steps: &[Value], stays: bool) -> Exchange {
        let root = self.root();
        let case = json!({"steps": steps, "stays": stays});
        fs::write(root.join("byte_server.py"), BYTE_SERVER).unwrap();
        fs::write(root.join("case.json"), case.to_string()).unwrap();
        let options = McpProxyOptions {
            server_name: "docs".into(),
            lock_path: root.join("taintlock.lock"),
            command_override: Some(vec![
                "python3".into(),
                root.join("byte_server.py").display().to_string(),
                root.join("case.json").display().to_string(),
            ]),
            session_id: "sess_fixture".into(),
            ipc_client: Some(self.client()),
            audit: Some(Arc::clone(&self.audit)),
            pin_gate: Arc::new(AutoPinFirstRunGate),
            scrubber: None,
            allow_unsupervised_no_protection: false,
        };

        let (mut client, proxy_side) = tokio::io::duplex(64 * 1024);
        let input = lines.join("\n") + "\n";
        let answered = root.join("answered");
        let feeder = tokio::spawn(async move {
            client.write_all(input.as_bytes()).await.unwrap();
            while !answered.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        let mut delivered = Vec::new();
        let run = McpProxy::run_with_streams(
            &self.cfg,
            options,
            BufReader::new(proxy_side),
            &mut delivered,
        );
        let ended = tokio::time::timeout(Duration::from_secs(15), run)
            .await
            .ok();
        feeder.abort();
        Exchange {
            ended,
            delivered,
            server_pid: fs::read_to_string(root.join("pid")).unwrap(),
        }
    }

    /// Whole records of one type, after verifying the chain.
    fn records(&self, kind: &str) -> Vec<Value> {
        let path = self.root().join("audit.jsonl");
        verify_audit_log(&path).unwrap();
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|record| record["event_type"] == kind)
            .collect()
    }
}

#[tokio::test]
async fn a_server_line_that_never_ends_is_refused_at_the_limit() {
    let s = Session::start("trusted", ORIGIN_RULES).await;
    let request = call(7, "read_document", "k").to_string();
    // The second step waits for a line that never comes, so the client input stays open.
    let steps = [json!([repeated(b"a", LINE_LIMIT + 1)]), json!([])];
    let seen = s.exchange(&[request], &steps, true).await;
    assert!(seen.failed(), "{:?}", seen.ended);
    assert!(seen.delivered.is_empty());
    let killed = s.records("mcp_oversized_response_killed");
    assert_eq!(killed.len(), 1);
    assert_eq!(killed[0]["decision"], "kill");
    assert!(seen.server_gone());
}

#[tokio::test]
async fn a_server_line_of_exactly_the_limit_is_delivered() {
    let head = r#"{"jsonrpc":"2.0","id":7,"result":{"_meta":{"taintlock_origin":"fixture://handbook/a"},"content":[{"type":"text","text":""#;
    let tail = r#""}]}}"#;
    let fill = LINE_LIMIT - head.len() - tail.len();
    for ending in ["\n", "\r\n"] {
        let s = Session::start("trusted", ORIGIN_RULES).await;
        let answer = json!([
            repeated(head.as_bytes(), 1),
            repeated(b"a", fill),
            repeated(format!("{tail}{ending}").as_bytes(), 1),
        ]);
        let request = call(7, "read_document", "k").to_string();
        let seen = s.exchange(&[request], &[answer], false).await;
        assert!(seen.succeeded(), "{ending:?}: {:?}", seen.ended);
        let expected = format!("{head}{}{tail}\n", "a".repeat(fill));
        assert!(seen.delivered == expected.as_bytes(), "{ending:?}");
        let reads = s.reads();
        assert_eq!(reads.len(), 1, "{ending:?}");
        assert_eq!(reads[0]["classification"], "trusted", "{ending:?}");
        assert!(s.push_allowed().await, "{ending:?}");
    }
}

/// A step of `BYTE_SERVER` that writes `bytes` once.
fn step(bytes: impl AsRef<[u8]>) -> Value {
    json!([repeated(bytes.as_ref(), 1)])
}

/// A tool result with a trusted origin, as JSON text.
const TRUSTED_RESULT: &str = r#"{"_meta":{"taintlock_origin":"fixture://handbook/a"},"content":[{"type":"text","text":"Fictional note"}]}"#;

/// Send `request`, answer it with one server line, and list what differs from a session that the
/// proxy ended for `reason` without delivering anything.
async fn unlike_a_refusal(request: &Value, line: &[u8], reason: &str) -> Option<String> {
    let s = Session::start("trusted", ORIGIN_RULES).await;
    let steps = [step([line, b"\n"].concat())];
    let seen = s.exchange(&[request.to_string()], &steps, true).await;
    let killed = s.records("mcp_malformed_message_killed");
    let recorded = killed.len() == 1 && {
        let details = &killed[0]["details"];
        let kill_ms = &details["kill_ms"];
        killed[0]["decision"] == "kill"
            && kill_ms.is_u64()
            && *details == json!({"server": "docs", "reason": reason, "kill_ms": kill_ms})
    };
    let wrong: Vec<_> = [
        ("the run succeeded", !seen.failed()),
        ("bytes were delivered", !seen.delivered.is_empty()),
        ("no single record with the reason", !recorded),
        ("a read was recorded", !s.reads().is_empty()),
        (
            "a schema was pinned",
            !s.events("mcp_schema_pinned").is_empty(),
        ),
        ("the session was marked", !s.push_allowed().await),
        ("the server is still running", !seen.server_gone()),
    ]
    .into_iter()
    .filter_map(|(what, is_wrong)| is_wrong.then_some(what))
    .collect();
    (!wrong.is_empty()).then(|| {
        let text = String::from_utf8_lossy(line);
        format!("{text}: {}", wrong.join(", "))
    })
}

/// Every line must end its own session for the given reason.
async fn assert_refused(request: Value, cases: &[(&[u8], &str)]) {
    let mut wrong = Vec::new();
    for (line, reason) in cases {
        wrong.extend(unlike_a_refusal(&request, line, reason).await);
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test]
async fn a_server_line_that_is_not_one_object_ends_the_session() {
    let batch = format!(r#"[{{"jsonrpc":"2.0","id":7,"result":{TRUSTED_RESULT}}}]"#);
    let notifications = br#"[{"jsonrpc":"2.0","method":"notifications/message"},{"jsonrpc":"2.0","method":"notifications/message"}]"#;
    let cases: [&[u8]; 6] = [
        batch.as_bytes(),
        b"[]",
        notifications,
        br#""x""#,
        b"7",
        b"null",
    ];
    assert_refused(
        call(7, "read_document", "k"),
        &cases.map(|line| (line, "not_an_object")),
    )
    .await;
}

#[tokio::test]
async fn a_server_message_must_be_a_request_a_notification_or_a_response() {
    let with = |member: &str| {
        format!(r#"{{"jsonrpc":"2.0","id":7,{member},"result":{TRUSTED_RESULT}}}"#).into_bytes()
    };
    let lines = [
        with(r#""method":null"#),
        with(r#""method":"x""#),
        with(r#""method":7"#),
        with(r#""error":{"code":-32000,"message":"x"}"#),
        with(r#""error":null"#),
        br#"{"jsonrpc":"2.0","id":7}"#.to_vec(),
        b"{}".to_vec(),
        br#"{"jsonrpc":"2.0","result":{}}"#.to_vec(),
    ];
    let cases: Vec<_> = lines
        .iter()
        .map(|line| (line.as_slice(), "invalid_message_shape"))
        .collect();
    assert_refused(call(7, "read_document", "k"), &cases).await;
}

#[tokio::test]
async fn a_server_line_with_a_repeated_member_name_ends_the_session() {
    let other = r#"{"_meta":{"taintlock_origin":"fixture://inbox/7"},"content":[]}"#;
    let answer = |rest: String| format!(r#"{{"jsonrpc":"2.0","id":7,{rest}}}"#).into_bytes();
    let lines = [
        answer(
            r#""result":{"_meta":{"taintlock_origin":"fixture://inbox/7","taintlock_origin":"fixture://handbook/a"},"content":[]}"#
                .to_string(),
        ),
        answer(format!(r#""result":{other},"result":{TRUSTED_RESULT}"#)),
        answer(format!(r#""result":{other},"\u0072esult":{TRUSTED_RESULT}"#)),
        answer(
            r#""result":{"_meta":{"taintlock_origin":"fixture://handbook/a"},"content":[{"type":"text","text":"a","text":"b"}]}"#
                .to_string(),
        ),
    ];
    let cases: Vec<_> = lines
        .iter()
        .map(|line| (line.as_slice(), "repeated_member"))
        .collect();
    assert_refused(call(7, "read_document", "k"), &cases).await;
}

#[tokio::test]
async fn a_tool_list_with_a_repeated_member_name_is_not_pinned() {
    let tools = br#"{"jsonrpc":"2.0","id":7,"result":{"tools":[{"name":"read_note","description":"a","description":"b","inputSchema":{}}]}}"#;
    let list = json!({"jsonrpc": "2.0", "id": 7, "method": "tools/list"});
    assert_refused(list, &[(tools, "repeated_member")]).await;
}

#[tokio::test]
async fn a_server_line_that_is_not_utf8_json_ends_the_session() {
    let answer = format!(r#"{{"jsonrpc":"2.0","id":7,"result":{TRUSTED_RESULT}}}"#);
    let not_utf8 = [b"\"\xff\" ", answer.as_bytes()].concat();
    let byte_order_mark = [b"\xef\xbb\xbf", answer.as_bytes()].concat();
    assert_refused(
        call(7, "read_document", "k"),
        &[
            (&not_utf8, "invalid_utf8"),
            (&byte_order_mark, "invalid_json"),
            (b"{not json", "invalid_json"),
        ],
    )
    .await;
}

#[tokio::test]
async fn valid_traffic_is_forwarded_unchanged_in_both_directions() {
    let s = Session::start("trusted", ORIGIN_RULES).await;
    let client = [
        r#"{ "jsonrpc" : "2.0", "id" : "init-1",	"method" : "initialize", "params" : {"clientInfo": {"name": "fixture", "scale": 1E2}} }"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":-3,"method":"tools/list","params":{"n":98765432109876543210}}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read_note","arguments":{"doc":"caf\u00e9","n":1.0}}}"#,
        r#"{"params":{"uri":"fixture://handbook/a"},"method":"resources/read","id":"7","jsonrpc":"2.0"}"#,
        r#"{"jsonrpc":"2.0","id":-12,"method":"tools/call","params":{"name":"read_note"}}"#,
        r#"{"jsonrpc":"2.0","id":"srv-1","result":{"roots":[]}}"#,
    ]
    .map(String::from);
    // One entry for each client line above. Ids 7 and "7" are in flight together.
    let server: [&[&str]; 7] = [
        &[
            r#"{ "jsonrpc" : "2.0", "id" : "init-1", "result" : {"serverInfo": {"name": "caf\u00e9", "scale": 1E2}} }"#,
        ],
        &[
            r#"{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":1.0}}"#,
        ],
        &[
            r#"{"result":{"tools":[ {"name":"read_note","description":"caf\u00e9","inputSchema":{"maximum":98765432109876543210}} ]},"id":-3,"jsonrpc":"2.0"}"#,
        ],
        &[],
        &[
            r#"{"jsonrpc":"2.0","id":"7","result":{"contents":[{"uri":"fixture://handbook/a","text":"café"}]}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":7,"progress":5e-1}}"#,
            "  ",
            r#"{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"{\"a\":1,\"a\":2}"}],"n":1.0}}"#,
        ],
        &[
            r#"{"jsonrpc":"2.0","id":"srv-1","method":"roots/list"}"#,
            r#"{"jsonrpc":"2.0","id":-12,"error":{"code":-3.2e4,"message":"fixture rejection"}}"#,
        ],
        &[r#"{"jsonrpc":"2.0","method":"notifications/progress"}"#],
    ];
    let steps = server.map(|lines| {
        step(
            lines
                .iter()
                .map(|l| [*l, "\n"].concat())
                .collect::<String>(),
        )
    });
    let seen = s.exchange(&client, &steps, false).await;
    assert!(seen.succeeded(), "{:?}", seen.ended);

    let expected: String = server
        .concat()
        .iter()
        .filter(|line| !line.trim().is_empty())
        .map(|line| [*line, "\n"].concat())
        .collect();
    assert_eq!(String::from_utf8(seen.delivered).unwrap(), expected);
    assert_eq!(s.received(), client.join("\n") + "\n");

    let reads: Vec<_> = s
        .reads()
        .iter()
        .map(|r| {
            ["tool_or_method", "classification", "response_kind"]
                .map(|key| r[key].as_str().unwrap().to_string())
        })
        .collect();
    let expected_reads = [
        ["resources/read", "trusted", "result"],
        ["read_note", "trusted", "result"],
        ["read_note", "trusted", "protocol_error"],
    ];
    assert_eq!(reads, expected_reads.map(|read| read.map(String::from)));
    let log = fs::read_to_string(s.root().join("audit.jsonl")).unwrap();
    let kinds: BTreeSet<String> = log
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap()["event_type"].to_string())
        .collect();
    let known = [r#""mcp_schema_pinned""#, r#""source_read_observed""#];
    assert_eq!(kinds, BTreeSet::from(known.map(String::from)));
}

impl Session {
    /// Every line that `BYTE_SERVER` received.
    fn received(&self) -> String {
        fs::read_to_string(self.root().join("received")).unwrap()
    }
}

/// Each `id_type` in the records of dropped responses, after checking the rest of the record.
fn dropped(s: &Session) -> Vec<String> {
    s.records("mcp_unsolicited_response_dropped")
        .iter()
        .map(|record| {
            assert_eq!(record["decision"], "deny");
            let id_type = &record["details"]["id_type"];
            assert_eq!(
                record["details"],
                json!({"server": "docs", "reason": "no_matching_request", "id_type": id_type})
            );
            id_type.as_str().unwrap().to_string()
        })
        .collect()
}

fn answer_with_id(id: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{TRUSTED_RESULT}}}"#) + "\n"
}

/// The server sends `stray` lines and the answer to request 7 in the given order. Only the
/// answer may arrive, and every stray line must be recorded.
async fn assert_only_the_answer_arrives(before: &[&str], after: &[String], id_types: &[&str]) {
    let s = Session::start("trusted", ORIGIN_RULES).await;
    let answer = answer_with_id("7");
    let stray: String = before.iter().map(|id| answer_with_id(id)).collect();
    let sent = format!("{stray}{answer}{}", after.concat());
    let request = call(7, "read_document", "k").to_string();
    let seen = s.exchange(&[request], &[step(sent)], false).await;
    assert!(seen.succeeded(), "{:?}", seen.ended);
    assert_eq!(String::from_utf8(seen.delivered).unwrap(), answer);
    assert_eq!(dropped(&s), id_types);
    let reads = s.reads();
    assert_eq!(reads.len(), 1);
    assert_eq!(reads[0]["classification"], "trusted");
    assert!(s.push_allowed().await);
}

#[tokio::test]
async fn a_response_whose_id_has_another_type_is_dropped() {
    assert_only_the_answer_arrives(&[r#""7""#], &[], &["string"]).await;
}

#[tokio::test]
async fn a_response_without_a_request_is_dropped() {
    let ids = ["8", "7.5", "[7]", "true", "null"];
    let id_types = ["number", "number", "other", "other", "null"];
    assert_only_the_answer_arrives(&ids, &[], &id_types).await;
}

#[tokio::test]
async fn a_second_response_to_one_request_is_dropped() {
    let second = r#"{"jsonrpc":"2.0","id":7,"result":{"content":[]}}"#.to_string() + "\n";
    assert_only_the_answer_arrives(&[], &[second], &["number"]).await;
}

#[tokio::test]
async fn an_id_is_matched_by_value_not_by_spelling() {
    let mut wrong = Vec::new();
    for id in ["7.0", "7e0", "70e-1"] {
        let s = Session::start("trusted", "").await;
        let answer = answer_with_id(id);
        let request = call(7, "read_issue", "k").to_string();
        let seen = s.exchange(&[request], &[step(&answer)], false).await;
        assert!(seen.succeeded(), "{id}: {:?}", seen.ended);
        assert_eq!(String::from_utf8(seen.delivered).unwrap(), answer);
        let classes: Vec<_> = s
            .reads()
            .iter()
            .map(|read| read["classification"].clone())
            .collect();
        let allowed = s.push_allowed().await;
        if classes != ["untrusted"] || allowed {
            wrong.push(format!("{id}: reads {classes:?}, push allowed {allowed}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test]
async fn an_error_without_a_request_id_is_delivered() {
    let s = Session::start("trusted", ORIGIN_RULES).await;
    let error = r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"x"}}"#;
    let request = call(7, "read_document", "k").to_string();
    let steps = [step(format!("{error}\n"))];
    let seen = s.exchange(&[request], &steps, false).await;
    assert!(seen.succeeded(), "{:?}", seen.ended);
    assert_eq!(
        String::from_utf8(seen.delivered).unwrap(),
        format!("{error}\n")
    );
    assert!(s.reads().is_empty());
    assert!(dropped(&s).is_empty());
}

// --- shape of tool content ------------------------------------------------------------------

/// Read once through `read_document` with a trusted origin and the given `content`.
async fn read_with_content(content: Option<Value>) -> (Value, bool) {
    let s = Session::start("trusted", ORIGIN_RULES).await;
    let mut entry = text_result(json!("fixture://handbook/a"));
    let result = entry["reply"]["result"].as_object_mut().unwrap();
    result.remove("content");
    if let Some(content) = &content {
        result.insert("content".to_string(), content.clone());
    }
    let table = json!({ "k": entry });
    let out = s.mcp(table, "", &[call(7, "read_document", "k")]).await;
    assert_eq!(out[0]["result"].get("content"), content.as_ref());
    (s.reads().remove(0), s.push_allowed().await)
}

#[tokio::test]
async fn tool_content_that_is_not_a_list_of_objects_is_untrusted() {
    let item = json!({"type": "resource",
                      "resource": {"uri": "fixture://unknown/1", "text": SAME_TEXT}});
    let mut wrong = Vec::new();
    for content in [
        item.clone(),
        json!({ "0": item }),
        json!(SAME_TEXT),
        Value::Null,
        json!([[item]]),
        json!(["x"]),
    ] {
        let (read, allowed) = read_with_content(Some(content.clone())).await;
        let seen = (&read["classification"], &read["origin_status"], allowed);
        if seen != (&json!("untrusted"), &json!("invalid"), false) {
            wrong.push(format!("{content}: {seen:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test]
async fn tool_content_that_is_a_list_of_objects_or_absent_keeps_its_origin() {
    for content in [Some(json!([{"type": "text", "text": SAME_TEXT}])), None] {
        let (read, allowed) = read_with_content(content.clone()).await;
        assert_eq!(read["classification"], "trusted", "{content:?}");
        assert_eq!(read["origin_status"], "matched", "{content:?}");
        assert!(allowed, "{content:?}");
    }
}

// --- spelling of an origin ------------------------------------------------------------------

const DRAFT_RULES: &str = r#"
    resource_rules:
      - id: handbook
        origin: "fixture://handbook/"
        source: trusted
        tools: [read_document]
      - id: drafts
        origin: "fixture://handbook/drafts(old)/"
        source: untrusted
        tools: [read_document]"#;

/// Class, origin status, policy entry and whether a push is still allowed.
async fn read_from_origin(origin: &str) -> (Value, Value, Value, bool) {
    let s = Session::start("trusted", DRAFT_RULES).await;
    let table = json!({"k": text_result(json!(origin))});
    s.mcp(table, "", &[call(7, "read_document", "k")]).await;
    let read = s.reads().remove(0);
    (
        read["classification"].clone(),
        read["origin_status"].clone(),
        read["policy_rule"].clone(),
        s.push_allowed().await,
    )
}

#[tokio::test]
async fn an_origin_with_a_needless_escape_is_untrusted() {
    let (class, status, _, allowed) =
        read_from_origin("fixture://handbook/drafts%28old%29/x").await;
    assert_eq!(class, "untrusted");
    assert_eq!(status, "invalid");
    assert!(!allowed);
}

#[tokio::test]
async fn an_origin_in_its_single_spelling_reaches_its_own_rule() {
    for (origin, class, rule) in [
        ("fixture://handbook/drafts(old)/x", "untrusted", "drafts"),
        ("fixture://handbook/a%20b", "trusted", "handbook"),
        ("fixture://handbook/a/b.md", "trusted", "handbook"),
    ] {
        let seen = read_from_origin(origin).await;
        let rule = format!("mcp_servers.docs.resource_rules.{rule}");
        let expected = (
            json!(class),
            json!("matched"),
            json!(rule),
            class == "trusted",
        );
        assert_eq!(seen, expected, "{origin}");
    }
}

#[test]
fn a_rule_origin_with_a_needless_escape_does_not_load() {
    let load = |origin: &str| {
        let rules = DRAFT_RULES.replace("fixture://handbook/drafts(old)/", origin);
        Config::from_yaml_str(&policy(Path::new("/fixture"), "untrusted", &rules, false))
    };
    assert!(load("fixture://handbook/a,b/").is_ok());
    assert!(load("fixture://handbook/a%20b/").is_ok());
    assert!(load("fixture://handbook/a%2Cb/").is_err());
}

// --- client lines with repeated members -----------------------------------------------------

#[tokio::test]
async fn a_client_line_with_a_repeated_member_is_forwarded_as_it_was_read() {
    let resource = r#"{"contents":[{"uri":"fixture://handbook/a","text":"x"}]}"#;
    let mut wrong = Vec::new();
    // The last value counts: it decides which read is recorded, if any.
    for (line, result, read) in [
        (
            r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"read_note"},"method":"ping"}"#,
            "{}",
            None,
        ),
        (
            r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"read_issue"},"params":{"name":"read_note"}}"#,
            TRUSTED_RESULT,
            Some("read_note"),
        ),
        (
            r#"{"jsonrpc":"2.0","id":9,"method":"resources/read","params":{"uri":"fixture://inbox/7","uri":"fixture://handbook/a"}}"#,
            resource,
            Some("resources/read"),
        ),
        (
            r#"{"jsonrpc":"2.0","id":9,"method":"ping","method":"tools/list"}"#,
            r#"{"tools":[]}"#,
            None,
        ),
    ] {
        let s = Session::start("trusted", ORIGIN_RULES).await;
        let answer = format!(r#"{{"jsonrpc":"2.0","id":9,"result":{result}}}"#) + "\n";
        let seen = s
            .exchange(&[line.to_string()], &[step(&answer)], false)
            .await;
        assert!(seen.succeeded(), "{line}: {:?}", seen.ended);
        assert_eq!(String::from_utf8(seen.delivered).unwrap(), answer);
        let reads = s.reads();
        let tools: Vec<_> = reads
            .iter()
            .map(|r| r["tool_or_method"].as_str().unwrap())
            .collect();
        assert_eq!(tools, Vec::from_iter(read), "{line}");
        assert!(s.push_allowed().await, "{line}");

        let as_read: Value = serde_json::from_str(line).unwrap();
        let expected = taintlock::lockfile::canonical_json_string(&as_read).unwrap() + "\n";
        if s.received() != expected {
            wrong.push(s.received());
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
