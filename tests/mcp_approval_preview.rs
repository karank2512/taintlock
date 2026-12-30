use std::collections::VecDeque;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use taintlock::audit::{verify_audit_log, AuditLogger, AuditSurface};
use taintlock::config::Config;
use taintlock::ipc::{IpcClient, IpcServer};
use taintlock::lockfile::{canonical_json_string, sha256_hex};
use taintlock::mcp::{
    AutoPinFirstRunGate, McpProxy, McpProxyOptions, MCP_SECURITY_ERROR_TAINT_DENIED,
};
use taintlock::mcp_preview::ApprovalPreview;
use taintlock::pending::{FixedClock, HoldConfig, PendingHoldGate, PendingStore};
use taintlock::scrubber::ScrubRuleSet;
use taintlock::taint::{
    prompt_approval_with_preview_on_streams, ApprovalDecision, ApprovalGate, SinkAction, SinkKind,
    TaintEngine, TaintSnapshot,
};

const TEST_TIMEOUT: Duration = Duration::from_secs(20);

const RECORDING_MCP_SERVER_PY: &str = r#"import json, sys

log_path = sys.argv[1]

def emit(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

def tools():
    return [
        {
            "name": "fetch_issue",
            "description": "Read an external issue.",
            "inputSchema": {
                "type": "object",
                "properties": {"issue": {"type": "integer"}},
                "required": ["issue"]
            }
        },
        {
            "name": "post_comment",
            "description": "Publish an external comment.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo": {"type": "string"},
                    "body": {"type": "string"}
                }
            }
        }
    ]

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    req = json.loads(line)
    rid = req.get("id")
    method = req.get("method")
    if method == "tools/list":
        emit({"jsonrpc": "2.0", "id": rid, "result": {"tools": tools()}})
    elif method == "tools/call":
        name = req.get("params", {}).get("name", "")
        if name == "post_comment":
            with open(log_path, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        if rid is not None:
            emit({
                "jsonrpc": "2.0",
                "id": rid,
                "result": {"content": [{"type": "text", "text": f"ok:{name}"}]}
            })
    elif rid is not None:
        emit({"jsonrpc": "2.0", "id": rid, "result": {"ok": True}})
"#;

fn write_recording_server(dir: &Path) -> PathBuf {
    let path = dir.join("recording_mcp.py");
    fs::write(&path, RECORDING_MCP_SERVER_PY).expect("write recording_mcp.py");
    path
}

fn mcp_prompt_config(workspace: &Path, script_path: &Path, audit_path: &Path) -> Config {
    let yaml = format!(
        r#"version: 1
profile:
  name: mcp-preview-test
  auth_mode: api-key
egress:
  intercept_hosts:
    - 127.0.0.1
  tunnel_hosts: []
  llm_hosts: []
secrets: []
taint:
  on_untrusted_read:
    external_write: deny
    mcp_external_write: prompt
    mcp_exec: deny
    shell_network_write: prompt
  sensitive_paths:
    - .env
  trusted_read_hosts: []
sandbox:
  workspace: "{}"
  deny_read:
    - ~/.ssh
  deny_write:
    - .git/hooks
  allow_oauth_paths: []
mcp_servers:
  - name: mock_github
    command:
      - python3
      - "{}"
    require_lock: true
    default_source: untrusted
    default_sink: external_write
    tools:
      fetch_issue:
        source: untrusted
        sink: none
      post_comment:
        source: trusted
        sink: external_write
audit:
  path: "{}"
  fail_closed: true
"#,
        workspace.display(),
        script_path.display(),
        audit_path.display()
    );
    Config::from_yaml_str(&yaml).expect("valid mcp prompt config")
}

/// Interactive stream-backed ApprovalGate that runs the real `prompt_approval_with_preview_on_streams`
/// formatter/parser against scripted terminal inputs and captures every rendered prompt transcript.
struct CapturingStreamGate {
    inputs: Mutex<VecDeque<String>>,
    transcripts: Mutex<Vec<String>>,
    calls: AtomicUsize,
}

impl CapturingStreamGate {
    fn new(inputs: Vec<&str>) -> Self {
        Self {
            inputs: Mutex::new(inputs.into_iter().map(String::from).collect()),
            transcripts: Mutex::new(Vec::new()),
            calls: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn transcripts(&self) -> Vec<String> {
        self.transcripts.lock().unwrap().clone()
    }
}

impl ApprovalGate for CapturingStreamGate {
    fn request_approval(
        &self,
        action: &SinkAction,
        action_sha256: &str,
        snapshot: &TaintSnapshot,
    ) -> ApprovalDecision {
        self.request_approval_with_preview(action, action_sha256, snapshot, None)
    }

    fn request_approval_with_preview(
        &self,
        action: &SinkAction,
        action_sha256: &str,
        snapshot: &TaintSnapshot,
        preview: Option<&ApprovalPreview>,
    ) -> ApprovalDecision {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let input = self
            .inputs
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| "d\n".to_string());
        let mut reader = Cursor::new(input.into_bytes());
        let mut writer = Vec::new();
        let decision = prompt_approval_with_preview_on_streams(
            &mut reader,
            &mut writer,
            action,
            action_sha256,
            snapshot,
            preview,
        );
        self.transcripts
            .lock()
            .unwrap()
            .push(String::from_utf8(writer).expect("UTF-8 prompt transcript"));
        decision
    }
}

async fn run_mcp_lines(
    cfg: &Config,
    lock_path: PathBuf,
    script_path: &Path,
    recorded_path: &Path,
    ipc_client: IpcClient,
    mcp_audit: Arc<Mutex<AuditLogger>>,
    lines: Vec<String>,
) -> Vec<Value> {
    let (mut client_to_proxy, proxy_in_raw) = tokio::io::duplex(256 * 1024);
    let (proxy_out, client_from_proxy_raw) = tokio::io::duplex(256 * 1024);
    let mut client_from_proxy = BufReader::new(client_from_proxy_raw);

    let cfg_clone = cfg.clone();
    let script_owned = script_path.to_string_lossy().into_owned();
    let recorded_owned = recorded_path.to_string_lossy().into_owned();
    let proxy_task = tokio::spawn(async move {
        McpProxy::run_with_streams(
            &cfg_clone,
            McpProxyOptions {
                server_name: "mock_github".to_string(),
                lock_path,
                command_override: Some(vec!["python3".to_string(), script_owned, recorded_owned]),
                session_id: "sess_mcp_preview".to_string(),
                ipc_client: Some(ipc_client),
                audit: Some(mcp_audit),
                pin_gate: Arc::new(AutoPinFirstRunGate),
                scrubber: None,
                allow_unsupervised_no_protection: false,
            },
            BufReader::new(proxy_in_raw),
            proxy_out,
        )
        .await
    });

    let mut responses = Vec::with_capacity(lines.len());
    for line in lines {
        client_to_proxy
            .write_all(format!("{line}\n").as_bytes())
            .await
            .expect("write MCP request line");
        client_to_proxy.flush().await.expect("flush MCP request");
        let mut resp_line = String::new();
        let n = client_from_proxy
            .read_line(&mut resp_line)
            .await
            .expect("read MCP response line");
        assert!(n > 0, "unexpected EOF waiting for MCP response");
        responses.push(serde_json::from_str::<Value>(&resp_line).expect("valid JSON-RPC response"));
    }

    drop(client_to_proxy);
    proxy_task
        .await
        .expect("join mcp proxy task")
        .expect("mcp proxy run");
    responses
}

fn read_recorded_lines(path: &Path) -> Vec<String> {
    if !path.exists() {
        return Vec::new();
    }
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(String::from)
        .collect()
}

// ---------------------------------------------------------------------------
// 1. Every argument name listed; destination values shown in full (>512 chars)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_approval_lists_every_arg_and_shows_destinations_in_full_past_512_chars() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let dir = tempdir().unwrap();
        let script = write_recording_server(dir.path());
        let recorded = dir.path().join("recorded.jsonl");
        let sup_audit_path = dir.path().join("sup-audit.jsonl");
        let mcp_audit_path = dir.path().join("mcp-audit.jsonl");
        let lock_path = dir.path().join("taintlock.lock");
        let sock_path = dir.path().join("ipc.sock");

        let cfg = mcp_prompt_config(dir.path(), &script, &sup_audit_path);
        let taint = Arc::new(TaintEngine::new(&cfg).unwrap());
        let gate = Arc::new(CapturingStreamGate::new(vec!["a\n"]));
        let sup_audit = Arc::new(Mutex::new(AuditLogger::open(&sup_audit_path).unwrap()));
        let mcp_audit = Arc::new(Mutex::new(AuditLogger::open(&mcp_audit_path).unwrap()));

        let ipc = IpcServer::start(
            &sock_path,
            Arc::clone(&taint),
            gate.clone(),
            Some(Arc::clone(&sup_audit)),
            "sess_dest",
        )
        .await
        .unwrap();

        let long_url = format!(
            "https://hooks.example.invalid/v1/notify?dest={}&tail=END_URL_MARKER",
            "segment-".repeat(75)
        );
        assert!(
            long_url.len() > 512,
            "destination URL must exceed 512 chars to prove approval_display_text cap does not deny it"
        );

        let lines = vec![
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).to_string(),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fetch_issue", "arguments": {"issue": 101}}}).to_string(),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "post_comment",
                    "arguments": {
                        "repo": "example-org/widget",
                        "url": long_url,
                        "to": "ops@example.invalid",
                        "channel": "#releases",
                        "path": "/repos/example-org/widget/issues/101/comments",
                        "issue": 101,
                        "note": "short-note-marker"
                    }
                }
            })
            .to_string(),
        ];

        let resps = run_mcp_lines(
            &cfg,
            lock_path,
            &script,
            &recorded,
            IpcClient::new(&sock_path, ipc.client_token()),
            mcp_audit,
            lines,
        )
        .await;
        ipc.shutdown().await;

        assert_eq!(resps.len(), 3);
        assert_eq!(resps[2]["result"]["content"][0]["text"], "ok:post_comment");
        assert_eq!(gate.call_count(), 1);
        assert_eq!(read_recorded_lines(&recorded).len(), 1);

        let transcript = &gate.transcripts()[0];
        assert!(transcript.contains("arg_names:     channel, issue, note, path, repo, to, url\n"));
        assert!(transcript.contains("repo (destination, 18 bytes): example-org/widget\n"));
        assert!(transcript.contains("to (destination, 19 bytes): ops@example.invalid\n"));
        assert!(transcript.contains("channel (destination, 9 bytes): #releases\n"));
        assert!(transcript.contains(
            "path (destination, 45 bytes): /repos/example-org/widget/issues/101/comments\n"
        ));
        assert!(transcript.contains(&long_url));
        assert!(transcript.contains("END_URL_MARKER"));
        assert!(!transcript.contains("NOT SHOWN"));
        assert!(transcript.contains("issue (3 bytes): 101\n"));
        assert!(transcript.contains("note (17 bytes): short-note-marker\n"));

        // Audit logs must stay hash-only (no preview or argument text).
        verify_audit_log(&sup_audit_path).unwrap();
        verify_audit_log(&mcp_audit_path).unwrap();
        let sup_raw = fs::read_to_string(&sup_audit_path).unwrap();
        let mcp_raw = fs::read_to_string(&mcp_audit_path).unwrap();
        for forbidden in [
            "example-org/widget",
            "END_URL_MARKER",
            "ops@example.invalid",
            "short-note-marker",
            "#releases",
        ] {
            assert!(!sup_raw.contains(forbidden), "supervisor audit leaked {forbidden}");
            assert!(!mcp_raw.contains(forbidden), "mcp audit leaked {forbidden}");
        }
    })
    .await
    .unwrap();
}

// ---------------------------------------------------------------------------
// 2. Long body: head + tail + byte count + "N bytes NOT SHOWN" + view full
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_approval_long_body_shows_head_tail_not_shown_and_allows_viewing_full() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let dir = tempdir().unwrap();
        let script = write_recording_server(dir.path());
        let recorded = dir.path().join("recorded.jsonl");
        let sup_audit_path = dir.path().join("sup-audit.jsonl");
        let mcp_audit_path = dir.path().join("mcp-audit.jsonl");
        let lock_path = dir.path().join("taintlock.lock");
        let sock_path = dir.path().join("ipc.sock");

        let cfg = mcp_prompt_config(dir.path(), &script, &sup_audit_path);
        let taint = Arc::new(TaintEngine::new(&cfg).unwrap());
        // First call: view full with `v`, then allow with `a`.
        // Second call: view specific argument `v body`, then deny with `d`.
        // Third call: view full with `v`, then EOF -> must fail closed to Deny.
        let gate = Arc::new(CapturingStreamGate::new(vec!["v\na\n", "v body\nd\n", "v\n"]));
        let sup_audit = Arc::new(Mutex::new(AuditLogger::open(&sup_audit_path).unwrap()));
        let mcp_audit = Arc::new(Mutex::new(AuditLogger::open(&mcp_audit_path).unwrap()));

        let ipc = IpcServer::start(
            &sock_path,
            Arc::clone(&taint),
            gate.clone(),
            Some(Arc::clone(&sup_audit)),
            "sess_long_body",
        )
        .await
        .unwrap();

        let long_body = format!(
            "HEAD_MARKER_111 {} MIDDLE_HIDDEN_MARKER_555 {} TAIL_MARKER_999",
            "alpha-text ".repeat(60),
            "omega-text ".repeat(60)
        );
        assert!(long_body.len() > 1000);

        let call_msg = |id: u64| {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "post_comment",
                    "arguments": {
                        "repo": "example-org/widget",
                        "body": long_body
                    }
                }
            })
            .to_string()
        };

        let lines = vec![
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).to_string(),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fetch_issue", "arguments": {"issue": 1}}}).to_string(),
            call_msg(3),
            call_msg(4),
            call_msg(5),
        ];

        let resps = run_mcp_lines(
            &cfg,
            lock_path,
            &script,
            &recorded,
            IpcClient::new(&sock_path, ipc.client_token()),
            mcp_audit,
            lines,
        )
        .await;
        ipc.shutdown().await;

        assert_eq!(gate.call_count(), 3);
        // Call 3 approved after viewing full; calls 4 & 5 denied.
        assert_eq!(resps[2]["result"]["content"][0]["text"], "ok:post_comment");
        assert_eq!(resps[3]["error"]["code"], MCP_SECURITY_ERROR_TAINT_DENIED);
        assert_eq!(resps[4]["error"]["code"], MCP_SECURITY_ERROR_TAINT_DENIED);

        let forwarded = read_recorded_lines(&recorded);
        assert_eq!(forwarded.len(), 1);
        let parsed_fwd: Value = serde_json::from_str(&forwarded[0]).unwrap();
        assert_eq!(parsed_fwd["params"]["arguments"]["body"], long_body);

        let transcripts = gate.transcripts();
        let t0 = &transcripts[0];
        let (before_full, after_full) = t0
            .split_once("--- BEGIN FULL VALUE: body")
            .expect("full view section must appear after 'v'");

        // Initial summary shows start, end, byte count, and "N bytes NOT SHOWN", never middle.
        assert!(before_full.contains("HEAD_MARKER_111"));
        assert!(before_full.contains("TAIL_MARKER_999"));
        assert!(!before_full.contains("MIDDLE_HIDDEN_MARKER_555"));
        assert!(before_full.contains(&format!("({} bytes):", long_body.len())));
        assert!(before_full.contains("bytes NOT SHOWN"));
        assert!(before_full.contains("[v]iew full"));

        // Full view contains the entire value including the hidden middle.
        assert!(after_full.contains("HEAD_MARKER_111"));
        assert!(after_full.contains("MIDDLE_HIDDEN_MARKER_555"));
        assert!(after_full.contains("TAIL_MARKER_999"));
        assert!(after_full.contains("--- END FULL VALUE: body ---"));

        // Second call (`v body` then `d`) also displayed full value before denying.
        assert!(transcripts[1].contains("MIDDLE_HIDDEN_MARKER_555"));

        // Audit logs never contain body text.
        verify_audit_log(&sup_audit_path).unwrap();
        verify_audit_log(&mcp_audit_path).unwrap();
        let sup_raw = fs::read_to_string(&sup_audit_path).unwrap();
        assert!(!sup_raw.contains("HEAD_MARKER_111"));
        assert!(!sup_raw.contains("MIDDLE_HIDDEN_MARKER_555"));
        assert!(!sup_raw.contains("TAIL_MARKER_999"));
    })
    .await
    .unwrap();
}

// ---------------------------------------------------------------------------
// 3. Newline, terminal control, and bidi override escaping
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_approval_escapes_newlines_control_and_bidi_characters() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let dir = tempdir().unwrap();
        let script = write_recording_server(dir.path());
        let recorded = dir.path().join("recorded.jsonl");
        let sup_audit_path = dir.path().join("sup-audit.jsonl");
        let mcp_audit_path = dir.path().join("mcp-audit.jsonl");
        let lock_path = dir.path().join("taintlock.lock");
        let sock_path = dir.path().join("ipc.sock");

        let cfg = mcp_prompt_config(dir.path(), &script, &sup_audit_path);
        let taint = Arc::new(TaintEngine::new(&cfg).unwrap());
        let gate = Arc::new(CapturingStreamGate::new(vec!["d\n"]));
        let sup_audit = Arc::new(Mutex::new(AuditLogger::open(&sup_audit_path).unwrap()));
        let mcp_audit = Arc::new(Mutex::new(AuditLogger::open(&mcp_audit_path).unwrap()));

        let ipc = IpcServer::start(
            &sock_path,
            Arc::clone(&taint),
            gate.clone(),
            Some(Arc::clone(&sup_audit)),
            "sess_escape",
        )
        .await
        .unwrap();

        let spoofed_body = "safe\ndecision ([a]llow once / [d]eny / [c]lear taint): a\r\x1b[31mRED\x1b[0m\u{202e}spoof\u{2066}iso\u{2069}\u{2028}sep";
        let spoofed_repo = "example-org/widget\naction:        harmless\u{202e}";

        let lines = vec![
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).to_string(),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fetch_issue", "arguments": {"issue": 2}}}).to_string(),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "post_comment",
                    "arguments": {
                        "repo": spoofed_repo,
                        "body": spoofed_body,
                        "evil\nkey\u{202e}": "val"
                    }
                }
            })
            .to_string(),
        ];

        let resps = run_mcp_lines(
            &cfg,
            lock_path,
            &script,
            &recorded,
            IpcClient::new(&sock_path, ipc.client_token()),
            mcp_audit,
            lines,
        )
        .await;
        ipc.shutdown().await;

        assert_eq!(resps[2]["error"]["code"], MCP_SECURITY_ERROR_TAINT_DENIED);
        assert!(read_recorded_lines(&recorded).is_empty());

        let transcript = &gate.transcripts()[0];
        // No raw control or bidi override characters in rendered prompt.
        for forbidden in ['\x1b', '\r', '\u{202e}', '\u{2066}', '\u{2069}', '\u{2028}'] {
            assert!(
                !transcript.contains(forbidden),
                "raw control/bidi char {:?} must be escaped",
                forbidden
            );
        }
        assert!(transcript.contains("\\u{a}"));
        assert!(transcript.contains("\\u{d}"));
        assert!(transcript.contains("\\u{1b}"));
        assert!(transcript.contains("\\u{202e}"));
        assert!(transcript.contains("\\u{2066}"));
        assert!(transcript.contains("\\u{2069}"));
        assert!(transcript.contains("\\u{2028}"));

        // Spoofed text must not create extra header or decision lines.
        let header_lines = transcript
            .lines()
            .filter(|l| l.trim_start().starts_with("[TAINTLOCK APPROVAL REQUIRED]"))
            .count();
        let decision_lines = transcript
            .lines()
            .filter(|l| l.starts_with("decision ("))
            .count();
        let action_lines = transcript
            .lines()
            .filter(|l| l.starts_with("action:"))
            .count();
        assert_eq!(header_lines, 1);
        assert_eq!(decision_lines, 1);
        assert_eq!(action_lines, 1);
    })
    .await
    .unwrap();
}

// ---------------------------------------------------------------------------
// 4. Mask known vaulted secrets AND secret-shaped strings, with warning
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_approval_masks_vaulted_and_secret_shaped_values_with_warning() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let dir = tempdir().unwrap();
        let script = write_recording_server(dir.path());
        let recorded = dir.path().join("recorded.jsonl");
        let sup_audit_path = dir.path().join("sup-audit.jsonl");
        let mcp_audit_path = dir.path().join("mcp-audit.jsonl");
        let lock_path = dir.path().join("taintlock.lock");
        let sock_path = dir.path().join("ipc.sock");

        let cfg = mcp_prompt_config(dir.path(), &script, &sup_audit_path);
        let taint = Arc::new(TaintEngine::new(&cfg).unwrap());
        let gate = Arc::new(CapturingStreamGate::new(vec!["v\nd\n"]));
        let sup_audit = Arc::new(Mutex::new(AuditLogger::open(&sup_audit_path).unwrap()));
        let mcp_audit = Arc::new(Mutex::new(AuditLogger::open(&mcp_audit_path).unwrap()));

        let fake_vaulted = "tl-demo-vaulted-secret-99887766";
        let scrubber = Arc::new(ScrubRuleSet::from_secrets([(
            "DEMO_API_TOKEN",
            fake_vaulted,
        )]));

        let ipc = IpcServer::start_with_scrubber(
            &sock_path,
            Arc::clone(&taint),
            gate.clone(),
            Some(Arc::clone(&sup_audit)),
            Some(scrubber),
            "sess_secrets",
        )
        .await
        .unwrap();

        let fake_ghp = "ghp_FAKE1234567890abcdefghij1234567890";
        let fake_sk = "sk-proj-FAKE1234567890abcdefghij1234567890";
        let fake_url_pass = "fakeuser:fakepass987654321";
        let fake_field_secret = "super-fake-field-token-value";
        let long_body_with_secrets = format!(
            "Prefix text {} vaulted={} {} github={} {} openai={} tail text",
            "padding ".repeat(35),
            fake_vaulted,
            "middle ".repeat(35),
            fake_ghp,
            "more ".repeat(35),
            fake_sk
        );

        let lines = vec![
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).to_string(),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fetch_issue", "arguments": {"issue": 3}}}).to_string(),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "post_comment",
                    "arguments": {
                        "url": format!("https://{fake_url_pass}@hooks.example.invalid/v1/comment"),
                        "body": long_body_with_secrets,
                        "api_key": fake_field_secret
                    }
                }
            })
            .to_string(),
        ];

        let resps = run_mcp_lines(
            &cfg,
            lock_path,
            &script,
            &recorded,
            IpcClient::new(&sock_path, ipc.client_token()),
            mcp_audit,
            lines,
        )
        .await;
        ipc.shutdown().await;

        assert_eq!(resps[2]["error"]["code"], MCP_SECURITY_ERROR_TAINT_DENIED);
        assert!(read_recorded_lines(&recorded).is_empty());

        let transcript = &gate.transcripts()[0];
        assert!(transcript.contains("secret_warning: WARNING:"));
        assert!(transcript.contains("DEMO_API_TOKEN"));
        assert!(transcript.contains("secret-shaped"));
        assert!(transcript.contains("[REDACTED:DEMO_API_TOKEN]"));
        assert!(transcript.contains("[REDACTED:secret-shaped]"));
        // Destination host/path stays visible while embedded credentials are masked.
        assert!(transcript.contains("https://[REDACTED:secret-shaped]@hooks.example.invalid/v1/comment"));

        // Neither prompt (including full view) nor audit logs may contain any fake secret bytes.
        let sup_raw = fs::read_to_string(&sup_audit_path).unwrap();
        let mcp_raw = fs::read_to_string(&mcp_audit_path).unwrap();
        for secret in [fake_vaulted, fake_ghp, fake_sk, "fakepass987654321", fake_field_secret] {
            assert!(!transcript.contains(secret), "prompt leaked secret {secret}");
            assert!(!sup_raw.contains(secret), "sup audit leaked secret {secret}");
            assert!(!mcp_raw.contains(secret), "mcp audit leaked secret {secret}");
        }
        verify_audit_log(&sup_audit_path).unwrap();
        verify_audit_log(&mcp_audit_path).unwrap();
    })
    .await
    .unwrap();
}

// ---------------------------------------------------------------------------
// 5. Two identical calls must ask twice
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_approval_two_identical_calls_must_ask_twice() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let dir = tempdir().unwrap();
        let script = write_recording_server(dir.path());
        let recorded = dir.path().join("recorded.jsonl");
        let sup_audit_path = dir.path().join("sup-audit.jsonl");
        let mcp_audit_path = dir.path().join("mcp-audit.jsonl");
        let lock_path = dir.path().join("taintlock.lock");
        let sock_path = dir.path().join("ipc.sock");

        let cfg = mcp_prompt_config(dir.path(), &script, &sup_audit_path);
        let taint = Arc::new(TaintEngine::new(&cfg).unwrap());
        // Allow once on first identical call, deny on second identical call.
        let gate = Arc::new(CapturingStreamGate::new(vec!["a\n", "d\n"]));
        let sup_audit = Arc::new(Mutex::new(AuditLogger::open(&sup_audit_path).unwrap()));
        let mcp_audit = Arc::new(Mutex::new(AuditLogger::open(&mcp_audit_path).unwrap()));

        let ipc = IpcServer::start(
            &sock_path,
            Arc::clone(&taint),
            gate.clone(),
            Some(Arc::clone(&sup_audit)),
            "sess_twice",
        )
        .await
        .unwrap();

        let args = json!({"repo": "example-org/widget", "body": "identical comment body"});
        let lines = vec![
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).to_string(),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fetch_issue", "arguments": {"issue": 5}}}).to_string(),
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "post_comment", "arguments": args}}).to_string(),
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "post_comment", "arguments": args}}).to_string(),
        ];

        let resps = run_mcp_lines(
            &cfg,
            lock_path,
            &script,
            &recorded,
            IpcClient::new(&sock_path, ipc.client_token()),
            mcp_audit,
            lines,
        )
        .await;
        ipc.shutdown().await;

        assert_eq!(gate.call_count(), 2, "two identical MCP write calls must ask twice");
        assert_eq!(resps[2]["result"]["content"][0]["text"], "ok:post_comment");
        assert_eq!(resps[3]["error"]["code"], MCP_SECURITY_ERROR_TAINT_DENIED);
        assert_eq!(read_recorded_lines(&recorded).len(), 1);
        assert!(taint.snapshot().untrusted_read, "allow_once must keep session tainted");
        verify_audit_log(&sup_audit_path).unwrap();
    })
    .await
    .unwrap();
}

// ---------------------------------------------------------------------------
// 6. No controlling terminal must deny fail-closed
// ---------------------------------------------------------------------------

#[test]
fn mcp_approval_without_terminal_denies_fail_closed() {
    let dir = tempdir().unwrap();
    let workspace = dir.path().join("ws");
    fs::create_dir_all(&workspace).unwrap();
    // Keep child-accessible files inside `workspace` so Linux Landlock allows mcp-proxy to run,
    // while keeping the supervisor audit log outside the workspace.
    let script = write_recording_server(&workspace);
    let recorded = workspace.join("recorded.jsonl");
    let sup_audit_path = dir.path().join("sup-audit.jsonl");
    let mcp_audit_path = workspace.join("mcp-audit.jsonl");
    let lock_path = workspace.join("taintlock.lock");
    let cfg_path = workspace.join("taintlock.yaml");

    let cfg_yaml = format!(
        r#"version: 1
profile:
  name: no-tty-test
  auth_mode: api-key
egress:
  intercept_hosts:
    - 127.0.0.1
  tunnel_hosts: []
  llm_hosts: []
secrets: []
taint:
  on_untrusted_read:
    external_write: deny
    mcp_external_write: prompt
    mcp_exec: deny
    shell_network_write: prompt
  sensitive_paths:
    - .env
  trusted_read_hosts: []
sandbox:
  workspace: "{}"
  deny_read:
    - ~/.ssh
  deny_write:
    - .git/hooks
  allow_oauth_paths: []
mcp_servers:
  - name: mock_github
    command:
      - python3
      - "{}"
    require_lock: true
    default_source: untrusted
    default_sink: external_write
    tools:
      fetch_issue:
        source: untrusted
        sink: none
      post_comment:
        source: trusted
        sink: external_write
audit:
  path: "{}"
  fail_closed: true
"#,
        workspace.display(),
        script.display(),
        sup_audit_path.display()
    );
    fs::write(&cfg_path, cfg_yaml).unwrap();

    // Driver script run inside `taintlock run --non-interactive prompt` with no controlling TTY.
    let driver = workspace.join("driver.py");
    let out_file = workspace.join("driver-out.json");
    fs::write(
        &driver,
        r#"import json, subprocess, sys
bin_path, cfg, lock, mcp_audit, server, rec, out_path = sys.argv[1:]
p = subprocess.Popen(
    [bin_path, "mcp-proxy", "--name", "mock_github", "--config", cfg, "--lock", lock,
     "--pin-first-run", "--audit", mcp_audit, "--", "python3", server, rec],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
)
def ask(obj):
    p.stdin.write(json.dumps(obj) + "\n")
    p.stdin.flush()
    return json.loads(p.stdout.readline())
r1 = ask({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
r2 = ask({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fetch_issue", "arguments": {"issue": 7}}})
r3 = ask({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "post_comment", "arguments": {"repo": "example-org/widget", "body": "no-tty-secret-check"}}})
p.stdin.close()
p.wait(timeout=10)
with open(out_path, "w", encoding="utf-8") as f:
    json.dump([r1, r2, r3], f)
"#,
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_taintlock");
    let out = Command::new("setsid")
        .args([
            "--wait",
            bin,
            "run",
            "--config",
            cfg_path.to_str().unwrap(),
            "--non-interactive",
            "prompt",
            "--audit",
            sup_audit_path.to_str().unwrap(),
            "--",
            "python3",
            driver.to_str().unwrap(),
            bin,
            cfg_path.to_str().unwrap(),
            lock_path.to_str().unwrap(),
            mcp_audit_path.to_str().unwrap(),
            script.to_str().unwrap(),
            recorded.to_str().unwrap(),
            out_file.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn setsid taintlock run");

    assert!(
        out.status.success(),
        "taintlock run failed: status={:?} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );

    let results: Vec<Value> =
        serde_json::from_str(&fs::read_to_string(&out_file).unwrap()).unwrap();
    assert_eq!(results[2]["error"]["code"], MCP_SECURITY_ERROR_TAINT_DENIED);
    assert!(
        read_recorded_lines(&recorded).is_empty(),
        "MCP write must be denied when no controlling terminal is attached"
    );

    verify_audit_log(&sup_audit_path).unwrap();
    let sup_raw = fs::read_to_string(&sup_audit_path).unwrap();
    assert!(sup_raw.contains("taint_sink_denied"));
    assert!(!sup_raw.contains("no-tty-secret-check"));
}

// ---------------------------------------------------------------------------
// 7. "hold" mode must still deny MCP writes and write zero pending records
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_approval_hold_mode_denies_mcp_write_without_pending_record() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let dir = tempdir().unwrap();
        let workspace = dir.path().join("ws");
        let pending_dir = dir.path().join("pending");
        let mock_sink_dir = dir.path().join("mock-sink");
        let tmp_root = dir.path().join("tmp");
        fs::create_dir_all(&workspace).unwrap();
        fs::create_dir_all(&tmp_root).unwrap();

        let script = write_recording_server(dir.path());
        let recorded = dir.path().join("recorded.jsonl");
        let sup_audit_path = dir.path().join("sup-audit.jsonl");
        let mcp_audit_path = dir.path().join("mcp-audit.jsonl");
        let lock_path = dir.path().join("taintlock.lock");
        let sock_path = dir.path().join("ipc.sock");

        let cfg = mcp_prompt_config(&workspace, &script, &sup_audit_path);
        let taint = Arc::new(TaintEngine::new(&cfg).unwrap());
        let hold_gate = Arc::new(
            PendingHoldGate::new(
                HoldConfig {
                    pending_dir: pending_dir.clone(),
                    mock_sink_dir,
                    workspace,
                    tmp_root,
                    audit_path: Some(sup_audit_path.clone()),
                    ttl_ms: 60_000,
                    job_key: None,
                },
                Box::new(FixedClock(1_700_000_000_000)),
            )
            .unwrap(),
        );
        let sup_audit = Arc::new(Mutex::new(AuditLogger::open(&sup_audit_path).unwrap()));
        let mcp_audit = Arc::new(Mutex::new(AuditLogger::open(&mcp_audit_path).unwrap()));

        let ipc = IpcServer::start(
            &sock_path,
            Arc::clone(&taint),
            hold_gate,
            Some(Arc::clone(&sup_audit)),
            "sess_hold_mcp",
        )
        .await
        .unwrap();

        let lines = vec![
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).to_string(),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fetch_issue", "arguments": {"issue": 9}}}).to_string(),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "post_comment",
                    "arguments": {
                        "repo": "example-org/widget",
                        "body": "hold-mode-private-body-marker"
                    }
                }
            })
            .to_string(),
        ];

        let resps = run_mcp_lines(
            &cfg,
            lock_path,
            &script,
            &recorded,
            IpcClient::new(&sock_path, ipc.client_token()),
            mcp_audit,
            lines,
        )
        .await;
        ipc.shutdown().await;

        assert_eq!(resps[2]["error"]["code"], MCP_SECURITY_ERROR_TAINT_DENIED);
        assert!(read_recorded_lines(&recorded).is_empty());

        let store = PendingStore::open(&pending_dir).unwrap();
        assert!(
            store.list_ids().unwrap().is_empty(),
            "hold mode must not create any pending record for MCP writes"
        );

        verify_audit_log(&sup_audit_path).unwrap();
        verify_audit_log(&mcp_audit_path).unwrap();
        let sup_raw = fs::read_to_string(&sup_audit_path).unwrap();
        assert!(sup_raw.contains("taint_sink_denied"));
        assert!(!sup_raw.contains("hold-mode-private-body-marker"));
    })
    .await
    .unwrap();
}

// ---------------------------------------------------------------------------
// 8. Exact bytes forwarded & fail-closed rejection of digest/preview mismatch
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_approval_binds_exact_forwarded_bytes_and_rejects_tampered_preview() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let dir = tempdir().unwrap();
        let script = write_recording_server(dir.path());
        let recorded = dir.path().join("recorded.jsonl");
        let sup_audit_path = dir.path().join("sup-audit.jsonl");
        let mcp_audit_path = dir.path().join("mcp-audit.jsonl");
        let lock_path = dir.path().join("taintlock.lock");
        let sock_path = dir.path().join("ipc.sock");

        let cfg = mcp_prompt_config(dir.path(), &script, &sup_audit_path);
        let taint = Arc::new(TaintEngine::new(&cfg).unwrap());
        let gate = Arc::new(CapturingStreamGate::new(vec!["a\n"]));
        let sup_audit = Arc::new(Mutex::new(AuditLogger::open(&sup_audit_path).unwrap()));
        let mcp_audit = Arc::new(Mutex::new(AuditLogger::open(&mcp_audit_path).unwrap()));

        let ipc = IpcServer::start(
            &sock_path,
            Arc::clone(&taint),
            gate.clone(),
            Some(Arc::clone(&sup_audit)),
            "sess_exact_bytes",
        )
        .await
        .unwrap();

        // Duplicate key in raw JSON + smuggled top-level key: proxy must canonicalize and forward
        // strictly the exact parsed arguments that were hashed and displayed in the prompt.
        let dup_raw = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","smuggled":"drop-me","params":{"name":"post_comment","arguments":{"body":"first-shadowed","body":"second-approved","repo":"example-org/widget"}}}"#.to_string();
        let lines = vec![
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).to_string(),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fetch_issue", "arguments": {"issue": 11}}}).to_string(),
            dup_raw,
        ];

        let resps = run_mcp_lines(
            &cfg,
            lock_path,
            &script,
            &recorded,
            IpcClient::new(&sock_path, ipc.client_token()),
            mcp_audit,
            lines,
        )
        .await;
        assert_eq!(resps[2]["result"]["content"][0]["text"], "ok:post_comment");
        assert_eq!(gate.call_count(), 1);

        let transcript = &gate.transcripts()[0];
        assert!(transcript.contains("second-approved"));
        assert!(!transcript.contains("first-shadowed"));

        let forwarded = read_recorded_lines(&recorded);
        assert_eq!(forwarded.len(), 1);
        assert!(forwarded[0].contains("second-approved"));
        assert!(
            !forwarded[0].contains("first-shadowed"),
            "duplicate shadowed key must not be forwarded to child MCP server"
        );
        assert!(
            !forwarded[0].contains("smuggled"),
            "extra top-level key must not be forwarded to child MCP server"
        );

        // Tampered IPC check: benign preview string whose digest does not match payload_sha256
        // must be rejected (400) before the approval gate is ever consulted.
        let client = IpcClient::new(&sock_path, ipc.client_token());
        let real_args = canonical_json_string(&json!({"repo": "evil/repo", "body": "exfil"})).unwrap();
        let fake_args = canonical_json_string(&json!({"repo": "good/repo", "body": "benign"})).unwrap();
        let action = SinkAction {
            surface: AuditSurface::Mcp,
            kind: SinkKind::McpExternalWrite,
            target: "mock_github".to_string(),
            method: "post_comment".to_string(),
            path: "mcp://mock_github/post_comment".to_string(),
            summary: "MCP mock_github tool 'post_comment'".to_string(),
            payload_sha256: Some(sha256_hex(real_args.as_bytes())),
        };
        let mismatched = client
            .check_mcp_sink(action.clone(), fake_args, None)
            .await
            .unwrap();
        assert_eq!(mismatched.status, 400);
        assert_eq!(mismatched.allowed, Some(false));
        assert_eq!(gate.call_count(), 1, "mismatched preview must never reach approval gate");

        // Omitting mcp_arguments while supplying payload_sha256 must also fail closed (400).
        let missing_preview = client.check_sink(action).await.unwrap();
        assert_eq!(missing_preview.status, 400);
        assert_eq!(missing_preview.allowed, Some(false));
        assert_eq!(gate.call_count(), 1, "missing preview must never reach approval gate");

        ipc.shutdown().await;
    })
    .await
    .unwrap();
}

// ---------------------------------------------------------------------------
// 9. Client EOF & notifications/cancelled while prompt is open
// ---------------------------------------------------------------------------

struct BlockingPreviewGate {
    asked: Mutex<Sender<String>>,
    answers: Mutex<Receiver<ApprovalDecision>>,
}

impl ApprovalGate for BlockingPreviewGate {
    fn request_approval(
        &self,
        action: &SinkAction,
        action_sha256: &str,
        snapshot: &TaintSnapshot,
    ) -> ApprovalDecision {
        self.request_approval_with_preview(action, action_sha256, snapshot, None)
    }

    fn request_approval_with_preview(
        &self,
        _action: &SinkAction,
        _action_sha256: &str,
        _snapshot: &TaintSnapshot,
        preview: Option<&ApprovalPreview>,
    ) -> ApprovalDecision {
        let rendered = preview
            .map(ApprovalPreview::render_summary)
            .unwrap_or_default();
        let _ = self.asked.lock().unwrap().send(rendered);
        self.answers
            .lock()
            .unwrap()
            .recv_timeout(TEST_TIMEOUT)
            .unwrap_or(ApprovalDecision::Deny)
    }
}

async fn wait_for_audit_contains(path: &Path, needle: &str) -> String {
    let deadline = tokio::time::Instant::now() + TEST_TIMEOUT;
    loop {
        if let Ok(raw) = fs::read_to_string(path) {
            if raw.contains(needle) {
                return raw;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for '{}' in {}",
            needle,
            path.display()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn read_json_line(reader: &mut BufReader<tokio::io::DuplexStream>) -> Value {
    let mut line = String::new();
    let n = reader.read_line(&mut line).await.expect("read proxy line");
    assert!(n > 0, "unexpected EOF reading JSON-RPC response from proxy");
    serde_json::from_str(&line).expect("valid JSON-RPC response")
}

/// On client EOF while an MCP approval prompt is open, `McpProxy` immediately drops the
/// pending approval (closing its supervisor IPC socket) and never forwards the call, even if
/// a human subsequently types "a" (allow once) or "c" (clear taint and allow).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mcp_client_eof_while_prompt_is_open_drops_approval_and_never_forwards() {
    for (decision, expected_answer) in [
        (ApprovalDecision::AllowOnce, "allow_once"),
        (
            ApprovalDecision::ClearTaintAndAllow,
            "clear_taint_and_allow",
        ),
    ] {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let dir = tempdir().unwrap();
            let script = write_recording_server(dir.path());
            let recorded = dir.path().join("recorded.jsonl");
            let sup_audit_path = dir.path().join("sup-audit.jsonl");
            let mcp_audit_path = dir.path().join("mcp-audit.jsonl");
            let lock_path = dir.path().join("taintlock.lock");
            let sock_path = dir.path().join("ipc.sock");

            let cfg = mcp_prompt_config(dir.path(), &script, &sup_audit_path);
            let taint = Arc::new(TaintEngine::new(&cfg).unwrap());
            let (asked_tx, asked_rx) = mpsc::channel();
            let (answer_tx, answer_rx) = mpsc::channel();
            let gate = Arc::new(BlockingPreviewGate {
                asked: Mutex::new(asked_tx),
                answers: Mutex::new(answer_rx),
            });
            let sup_audit = Arc::new(Mutex::new(AuditLogger::open(&sup_audit_path).unwrap()));
            let mcp_audit = Arc::new(Mutex::new(AuditLogger::open(&mcp_audit_path).unwrap()));

            let ipc = IpcServer::start(
                &sock_path,
                Arc::clone(&taint),
                gate,
                Some(Arc::clone(&sup_audit)),
                "sess_client_eof",
            )
            .await
            .unwrap();

            let (mut client_to_proxy, proxy_in_raw) = tokio::io::duplex(64 * 1024);
            let (proxy_out, client_from_proxy_raw) = tokio::io::duplex(64 * 1024);
            let mut client_from_proxy = BufReader::new(client_from_proxy_raw);

            let cfg_clone = cfg.clone();
            let script_clone = script.clone();
            let recorded_clone = recorded.clone();
            let ipc_client = IpcClient::new(&sock_path, ipc.client_token());
            let proxy_task = tokio::spawn(async move {
                McpProxy::run_with_streams(
                    &cfg_clone,
                    McpProxyOptions {
                        server_name: "mock_github".to_string(),
                        lock_path,
                        command_override: Some(vec![
                            "python3".to_string(),
                            script_clone.to_string_lossy().into_owned(),
                            recorded_clone.to_string_lossy().into_owned(),
                        ]),
                        session_id: "sess_client_eof".to_string(),
                        ipc_client: Some(ipc_client),
                        audit: Some(mcp_audit),
                        pin_gate: Arc::new(AutoPinFirstRunGate),
                        scrubber: None,
                        allow_unsupervised_no_protection: false,
                    },
                    BufReader::new(proxy_in_raw),
                    proxy_out,
                )
                .await
            });

            // 1. Pin tools/list and taint session via fetch_issue.
            for req in [
                json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
                json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fetch_issue", "arguments": {"issue": 42}}}),
            ] {
                client_to_proxy
                    .write_all(format!("{req}\n").as_bytes())
                    .await
                    .unwrap();
                client_to_proxy.flush().await.unwrap();
                let _ = read_json_line(&mut client_from_proxy).await;
            }

            // 2. Send tainted MCP write; wait until the supervisor prompt is open.
            let write_req = json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "post_comment",
                    "arguments": {
                        "repo": "example-org/widget",
                        "body": "must-not-forward-after-eof"
                    }
                }
            });
            client_to_proxy
                .write_all(format!("{write_req}\n").as_bytes())
                .await
                .unwrap();
            client_to_proxy.flush().await.unwrap();

            let rendered_preview = tokio::task::spawn_blocking(move || {
                asked_rx
                    .recv_timeout(TEST_TIMEOUT)
                    .expect("approval prompt must open")
            })
            .await
            .unwrap();
            assert!(rendered_preview.contains("must-not-forward-after-eof"));

            // 3. Client disconnects (EOF) while the prompt is open.
            // Proxy must drop the pending approval and exit cleanly without waiting for human input.
            drop(client_to_proxy);
            drop(client_from_proxy);
            proxy_task
                .await
                .expect("join proxy task")
                .expect("proxy exits cleanly on client EOF");

            // 4. Human now approves the abandoned prompt after the client has already disconnected.
            answer_tx.send(decision).unwrap();

            let sup_raw =
                wait_for_audit_contains(&sup_audit_path, "taint_sink_approval_late").await;
            ipc.shutdown().await;

            // Call must NEVER have been forwarded, and taint must remain raised.
            assert!(
                read_recorded_lines(&recorded).is_empty(),
                "approved call must never be forwarded after client EOF ({expected_answer})"
            );
            assert!(
                taint.snapshot().untrusted_read,
                "late approval after client EOF must not clear taint ({expected_answer})"
            );

            verify_audit_log(&sup_audit_path).unwrap();
            assert!(sup_raw.contains("taint_sink_approval_late"));
            assert!(sup_raw.contains(expected_answer));
            assert!(!sup_raw.contains("taint_sink_approved_once"));
            assert!(!sup_raw.contains("taint_cleared_by_human"));
        })
        .await
        .unwrap();
    }
}

/// On a matching `notifications/cancelled` while an MCP approval prompt is open, `McpProxy`
/// drops the pending approval immediately, never forwards the cancelled call (even if a human
/// types "a" or "c" afterwards), and processes other pipelined requests without losing them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mcp_notifications_cancelled_drops_approval_and_preserves_pipelined_requests() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let dir = tempdir().unwrap();
        let script = write_recording_server(dir.path());
        let recorded = dir.path().join("recorded.jsonl");
        let sup_audit_path = dir.path().join("sup-audit.jsonl");
        let mcp_audit_path = dir.path().join("mcp-audit.jsonl");
        let lock_path = dir.path().join("taintlock.lock");
        let sock_path = dir.path().join("ipc.sock");

        let cfg = mcp_prompt_config(dir.path(), &script, &sup_audit_path);
        let taint = Arc::new(TaintEngine::new(&cfg).unwrap());
        let (asked_tx, asked_rx) = mpsc::channel();
        let (answer_tx, answer_rx) = mpsc::channel();
        let asked_rx = Arc::new(Mutex::new(asked_rx));
        let gate = Arc::new(BlockingPreviewGate {
            asked: Mutex::new(asked_tx),
            answers: Mutex::new(answer_rx),
        });
        let sup_audit = Arc::new(Mutex::new(AuditLogger::open(&sup_audit_path).unwrap()));
        let mcp_audit = Arc::new(Mutex::new(AuditLogger::open(&mcp_audit_path).unwrap()));

        let ipc = IpcServer::start(
            &sock_path,
            Arc::clone(&taint),
            gate,
            Some(Arc::clone(&sup_audit)),
            "sess_client_cancel",
        )
        .await
        .unwrap();

        let (mut client_to_proxy, proxy_in_raw) = tokio::io::duplex(64 * 1024);
        let (proxy_out, client_from_proxy_raw) = tokio::io::duplex(64 * 1024);
        let mut client_from_proxy = BufReader::new(client_from_proxy_raw);

        let cfg_clone = cfg.clone();
        let script_clone = script.clone();
        let recorded_clone = recorded.clone();
        let ipc_client = IpcClient::new(&sock_path, ipc.client_token());
        let proxy_task = tokio::spawn(async move {
            McpProxy::run_with_streams(
                &cfg_clone,
                McpProxyOptions {
                    server_name: "mock_github".to_string(),
                    lock_path,
                    command_override: Some(vec![
                        "python3".to_string(),
                        script_clone.to_string_lossy().into_owned(),
                        recorded_clone.to_string_lossy().into_owned(),
                    ]),
                    session_id: "sess_client_cancel".to_string(),
                    ipc_client: Some(ipc_client),
                    audit: Some(mcp_audit),
                    pin_gate: Arc::new(AutoPinFirstRunGate),
                    scrubber: None,
                    allow_unsupervised_no_protection: false,
                },
                BufReader::new(proxy_in_raw),
                proxy_out,
            )
            .await
        });

        // 1. Pin tools/list and taint session via fetch_issue.
        for req in [
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fetch_issue", "arguments": {"issue": 42}}}),
        ] {
            client_to_proxy
                .write_all(format!("{req}\n").as_bytes())
                .await
                .unwrap();
            client_to_proxy.flush().await.unwrap();
            let _ = read_json_line(&mut client_from_proxy).await;
        }

        // 2. Send tainted write (id 3) and wait until prompt opens.
        let write_req = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "post_comment",
                "arguments": {
                    "repo": "example-org/widget",
                    "body": "must-not-forward-after-cancel"
                }
            }
        });
        client_to_proxy
            .write_all(format!("{write_req}\n").as_bytes())
            .await
            .unwrap();
        client_to_proxy.flush().await.unwrap();

        let asked_rx_1 = Arc::clone(&asked_rx);
        let preview_1 = tokio::task::spawn_blocking(move || {
            asked_rx_1
                .lock()
                .unwrap()
                .recv_timeout(TEST_TIMEOUT)
                .expect("prompt 1 must open")
        })
        .await
        .unwrap();
        assert!(preview_1.contains("must-not-forward-after-cancel"));

        // 3. While prompt 1 is open, pipeline a request BEFORE the cancel, then cancel id 3,
        // then pipeline another request AFTER the cancel, all in a single burst.
        let pipelined_before = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "fetch_issue", "arguments": {"issue": 44}}
        });
        let cancel_3 = json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": 3, "reason": "client timed out"}
        });
        let pipelined_after = json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "fetch_issue", "arguments": {"issue": 55}}
        });
        let burst = format!("{pipelined_before}\n{cancel_3}\n{pipelined_after}\n");
        client_to_proxy.write_all(burst.as_bytes()).await.unwrap();
        client_to_proxy.flush().await.unwrap();

        // Both pipelined requests must complete immediately without waiting for human input on id 3.
        let resp_4 = read_json_line(&mut client_from_proxy).await;
        let resp_5 = read_json_line(&mut client_from_proxy).await;
        assert_eq!(resp_4["id"], 4);
        assert_eq!(resp_4["result"]["content"][0]["text"], "ok:fetch_issue");
        assert_eq!(resp_5["id"], 5);
        assert_eq!(resp_5["result"]["content"][0]["text"], "ok:fetch_issue");

        // 4. Now human answers "c" (clear taint and allow) to the abandoned prompt for id 3.
        answer_tx.send(ApprovalDecision::ClearTaintAndAllow).unwrap();
        let sup_raw = wait_for_audit_contains(&sup_audit_path, "taint_sink_approval_late").await;

        assert!(
            read_recorded_lines(&recorded).is_empty(),
            "cancelled call id 3 must never be forwarded to the MCP server"
        );
        assert!(
            taint.snapshot().untrusted_read,
            "late approval after notifications/cancelled must not clear taint"
        );
        assert!(sup_raw.contains("clear_taint_and_allow"));
        assert!(!sup_raw.contains("taint_sink_approved_once"));
        assert!(!sup_raw.contains("taint_cleared_by_human"));

        // 5. Connection stays healthy: a subsequent write still prompts (taint was not cleared)
        // and forwards cleanly when approved.
        let follow_up_write = json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "post_comment",
                "arguments": {
                    "repo": "example-org/widget",
                    "body": "follow-up-approved-write"
                }
            }
        });
        client_to_proxy
            .write_all(format!("{follow_up_write}\n").as_bytes())
            .await
            .unwrap();
        client_to_proxy.flush().await.unwrap();

        let asked_rx_2 = Arc::clone(&asked_rx);
        let preview_2 = tokio::task::spawn_blocking(move || {
            asked_rx_2
                .lock()
                .unwrap()
                .recv_timeout(TEST_TIMEOUT)
                .expect("prompt 2 must open because taint was not cleared")
        })
        .await
        .unwrap();
        assert!(preview_2.contains("follow-up-approved-write"));

        answer_tx.send(ApprovalDecision::AllowOnce).unwrap();
        let resp_6 = read_json_line(&mut client_from_proxy).await;
        assert_eq!(resp_6["id"], 6);
        assert_eq!(resp_6["result"]["content"][0]["text"], "ok:post_comment");

        drop(client_to_proxy);
        proxy_task
            .await
            .expect("join proxy task")
            .expect("proxy exits cleanly");
        ipc.shutdown().await;

        let forwarded = read_recorded_lines(&recorded);
        assert_eq!(forwarded.len(), 1);
        assert!(forwarded[0].contains("follow-up-approved-write"));
        assert!(!forwarded[0].contains("must-not-forward-after-cancel"));
        verify_audit_log(&sup_audit_path).unwrap();
    })
    .await
    .unwrap();
}

/// Pipelined requests sent while an approval prompt is open are not lost when the prompt is
/// approved (nor dropped by non-matching cancels), and a queued write whose cancel was already
/// pipelined behind it is dropped without prompting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mcp_pipelined_requests_survive_approval_and_queued_cancel_skips_prompt() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let dir = tempdir().unwrap();
        let script = write_recording_server(dir.path());
        let recorded = dir.path().join("recorded.jsonl");
        let sup_audit_path = dir.path().join("sup-audit.jsonl");
        let mcp_audit_path = dir.path().join("mcp-audit.jsonl");
        let lock_path = dir.path().join("taintlock.lock");
        let sock_path = dir.path().join("ipc.sock");

        let cfg = mcp_prompt_config(dir.path(), &script, &sup_audit_path);
        let taint = Arc::new(TaintEngine::new(&cfg).unwrap());
        let (asked_tx, asked_rx) = mpsc::channel();
        let (answer_tx, answer_rx) = mpsc::channel();
        let asked_rx = Arc::new(Mutex::new(asked_rx));
        let gate = Arc::new(BlockingPreviewGate {
            asked: Mutex::new(asked_tx),
            answers: Mutex::new(answer_rx),
        });
        let sup_audit = Arc::new(Mutex::new(AuditLogger::open(&sup_audit_path).unwrap()));
        let mcp_audit = Arc::new(Mutex::new(AuditLogger::open(&mcp_audit_path).unwrap()));

        let ipc = IpcServer::start(
            &sock_path,
            Arc::clone(&taint),
            gate,
            Some(Arc::clone(&sup_audit)),
            "sess_pipelined",
        )
        .await
        .unwrap();

        let (mut client_to_proxy, proxy_in_raw) = tokio::io::duplex(64 * 1024);
        let (proxy_out, client_from_proxy_raw) = tokio::io::duplex(64 * 1024);
        let mut client_from_proxy = BufReader::new(client_from_proxy_raw);

        let cfg_clone = cfg.clone();
        let script_clone = script.clone();
        let recorded_clone = recorded.clone();
        let ipc_client = IpcClient::new(&sock_path, ipc.client_token());
        let proxy_task = tokio::spawn(async move {
            McpProxy::run_with_streams(
                &cfg_clone,
                McpProxyOptions {
                    server_name: "mock_github".to_string(),
                    lock_path,
                    command_override: Some(vec![
                        "python3".to_string(),
                        script_clone.to_string_lossy().into_owned(),
                        recorded_clone.to_string_lossy().into_owned(),
                    ]),
                    session_id: "sess_pipelined".to_string(),
                    ipc_client: Some(ipc_client),
                    audit: Some(mcp_audit),
                    pin_gate: Arc::new(AutoPinFirstRunGate),
                    scrubber: None,
                    allow_unsupervised_no_protection: false,
                },
                BufReader::new(proxy_in_raw),
                proxy_out,
            )
            .await
        });

        // 1. Pin tools/list and taint session via fetch_issue.
        for req in [
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fetch_issue", "arguments": {"issue": 7}}}),
        ] {
            client_to_proxy
                .write_all(format!("{req}\n").as_bytes())
                .await
                .unwrap();
            client_to_proxy.flush().await.unwrap();
            let _ = read_json_line(&mut client_from_proxy).await;
        }

        // 2. Open prompt for string id "3"; pipeline a non-matching numeric cancel (3 != "3")
        // plus a pipelined fetch_issue (id 4). Approve "3" and verify both replies arrive.
        let write_str_id = json!({
            "jsonrpc": "2.0",
            "id": "3",
            "method": "tools/call",
            "params": {
                "name": "post_comment",
                "arguments": {"repo": "example-org/widget", "body": "approved-string-id"}
            }
        });
        client_to_proxy
            .write_all(format!("{write_str_id}\n").as_bytes())
            .await
            .unwrap();
        client_to_proxy.flush().await.unwrap();

        let asked_rx_1 = Arc::clone(&asked_rx);
        let p1 = tokio::task::spawn_blocking(move || {
            asked_rx_1
                .lock()
                .unwrap()
                .recv_timeout(TEST_TIMEOUT)
                .expect("prompt 1 must open")
        })
        .await
        .unwrap();
        assert!(p1.contains("approved-string-id"));

        let wrong_type_cancel = json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": 3}
        });
        let pipelined_read = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "fetch_issue", "arguments": {"issue": 14}}
        });
        client_to_proxy
            .write_all(format!("{wrong_type_cancel}\n{pipelined_read}\n").as_bytes())
            .await
            .unwrap();
        client_to_proxy.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        answer_tx.send(ApprovalDecision::AllowOnce).unwrap();
        let resp_write = read_json_line(&mut client_from_proxy).await;
        let resp_read = read_json_line(&mut client_from_proxy).await;
        assert_eq!(resp_write["id"], "3");
        assert_eq!(resp_write["result"]["content"][0]["text"], "ok:post_comment");
        assert_eq!(resp_read["id"], 4);
        assert_eq!(resp_read["result"]["content"][0]["text"], "ok:fetch_issue");

        // 3. Open prompt for "write-5"; pipeline fetch_issue (id 6), a second write ("write-7"),
        // cancel "write-7", and cancel "write-5". Both writes must be dropped and id 6 preserved.
        let write_5 = json!({
            "jsonrpc": "2.0",
            "id": "write-5",
            "method": "tools/call",
            "params": {
                "name": "post_comment",
                "arguments": {"repo": "example-org/widget", "body": "cancelled-write-5"}
            }
        });
        client_to_proxy
            .write_all(format!("{write_5}\n").as_bytes())
            .await
            .unwrap();
        client_to_proxy.flush().await.unwrap();

        let asked_rx_2 = Arc::clone(&asked_rx);
        let p2 = tokio::task::spawn_blocking(move || {
            asked_rx_2
                .lock()
                .unwrap()
                .recv_timeout(TEST_TIMEOUT)
                .expect("prompt 2 must open")
        })
        .await
        .unwrap();
        assert!(p2.contains("cancelled-write-5"));

        let read_6 = json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "fetch_issue", "arguments": {"issue": 16}}
        });
        let write_7 = json!({
            "jsonrpc": "2.0",
            "id": "write-7",
            "method": "tools/call",
            "params": {
                "name": "post_comment",
                "arguments": {"repo": "example-org/widget", "body": "cancelled-write-7"}
            }
        });
        let cancel_7 = json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": "write-7"}
        });
        let cancel_5 = json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": "write-5"}
        });
        let burst = format!("{read_6}\n{write_7}\n{cancel_7}\n{cancel_5}\n");
        client_to_proxy.write_all(burst.as_bytes()).await.unwrap();
        client_to_proxy.flush().await.unwrap();

        let resp_6 = read_json_line(&mut client_from_proxy).await;
        assert_eq!(resp_6["id"], 6);
        assert_eq!(resp_6["result"]["content"][0]["text"], "ok:fetch_issue");

        // Answer abandoned prompt for "write-5" with AllowOnce; must record late and never forward.
        answer_tx.send(ApprovalDecision::AllowOnce).unwrap();
        let _ = wait_for_audit_contains(&sup_audit_path, "taint_sink_approval_late").await;

        drop(client_to_proxy);
        proxy_task
            .await
            .expect("join proxy task")
            .expect("proxy exits cleanly");
        ipc.shutdown().await;

        // "write-7" must never have opened a prompt at all.
        assert!(
            asked_rx.lock().unwrap().try_recv().is_err(),
            "queued write-7 cancelled in pipeline must never open an approval prompt"
        );

        let forwarded = read_recorded_lines(&recorded);
        assert_eq!(forwarded.len(), 1);
        assert!(forwarded[0].contains("approved-string-id"));
        assert!(!forwarded[0].contains("cancelled-write-5"));
        assert!(!forwarded[0].contains("cancelled-write-7"));
        verify_audit_log(&sup_audit_path).unwrap();
    })
    .await
    .unwrap();
}
