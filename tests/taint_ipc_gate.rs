use std::collections::VecDeque;
use std::fs;
use std::io::Cursor;
use std::net::SocketAddr;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use taintlock::audit::{verify_audit_log, AuditLogger, AuditSurface};
use taintlock::ca::SessionCa;
use taintlock::config::{AuthMode, Config};
use taintlock::ipc::{IpcClient, IpcServer};
use taintlock::proxy::{ProxyOptions, ProxyServer};
use taintlock::taint::{
    prompt_approval_on_streams, ApprovalDecision, ApprovalGate, NonInteractiveDenyGate, SinkAction,
    SinkEvaluation, SinkKind, TaintEngine, TaintSnapshot,
};
use taintlock::vault::SecretVault;

struct MockServer {
    addr: SocketAddr,
    webhook_hits: Arc<AtomicUsize>,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl MockServer {
    async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

async fn start_mock_https_server(upstream_ca: Arc<SessionCa>, cert_host: &str) -> MockServer {
    let server_cfg = upstream_ca
        .server_config_for_host(cert_host)
        .expect("mint mock leaf cert");
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock server");
    let addr = listener.local_addr().expect("mock addr");
    let webhook_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&webhook_hits);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else { break };
                    let acceptor = acceptor.clone();
                    let hits = Arc::clone(&hits_clone);
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else { return };
                        let mut reader = BufReader::new(tls);

                        let mut req_line = String::new();
                        if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let mut parts = req_line.split_whitespace();
                        let method = parts.next().unwrap_or("").to_string();
                        let path = parts.next().unwrap_or("/").to_string();

                        let mut content_len = 0usize;
                        loop {
                            let mut line = String::new();
                            if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                                return;
                            }
                            let trimmed = line.trim_end_matches(['\r', '\n']);
                            if trimmed.is_empty() {
                                break;
                            }
                            if let Some((k, v)) = trimmed.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }

                        if content_len > 0 {
                            let mut body = vec![0u8; content_len];
                            let _ = reader.read_exact(&mut body).await;
                        }

                        if method == "POST" && path == "/v1/webhook" {
                            hits.fetch_add(1, Ordering::SeqCst);
                        }

                        let body = format!("ok {} {}", method, path);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let mut stream = reader.into_inner();
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.flush().await;
                    });
                }
            }
        }
    });

    MockServer {
        addr,
        webhook_hits,
        shutdown_tx,
        task,
    }
}

fn yaml_host_list(hosts: &[&str]) -> String {
    if hosts.is_empty() {
        return "[]".to_string();
    }
    let mut out = String::new();
    for host in hosts {
        out.push_str("\n    - ");
        out.push_str(host);
    }
    out
}

fn day3_config(external_write: &str, trusted_read_hosts: &[&str], llm_hosts: &[&str]) -> Config {
    let trusted_yaml = yaml_host_list(trusted_read_hosts);
    let llm_yaml = yaml_host_list(llm_hosts);
    let yaml = format!(
        r#"version: 1
profile:
  name: day3-taint
  auth_mode: api-key
egress:
  intercept_hosts:
    - 127.0.0.1
    - localhost
  tunnel_hosts: []
  llm_hosts: {llm_yaml}
secrets: []
taint:
  on_untrusted_read:
    external_write: {external_write}
    mcp_external_write: deny
    mcp_exec: deny
    shell_network_write: prompt
  sensitive_paths:
    - .env
  trusted_read_hosts: {trusted_yaml}
sandbox:
  workspace: "."
  deny_read:
    - ~/.ssh
  deny_write:
    - .git/hooks
  allow_oauth_paths: []
mcp_servers: []
audit:
  path: .taintlock/audit.jsonl
  fail_closed: true
"#
    );
    Config::from_yaml_str(&yaml).expect("valid day3 config")
}

async fn curl_request(
    proxy_url: &str,
    ca_pem_path: &str,
    method: &str,
    url: &str,
    body: Option<&str>,
) -> String {
    let proxy_url = proxy_url.to_string();
    let ca_pem_path = ca_pem_path.to_string();
    let method = method.to_string();
    let url = url.to_string();
    let body = body.map(String::from);

    let out = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new("curl");
        cmd.env("HTTPS_PROXY", &proxy_url)
            .env("NO_PROXY", "")
            .env("no_proxy", "")
            .env("CURL_CA_BUNDLE", &ca_pem_path)
            .args(["-sS", "-i", "--http1.1", "-X", &method]);
        if let Some(payload) = &body {
            cmd.args(["-d", payload]);
        }
        cmd.arg(&url);
        cmd.output().expect("spawn curl")
    })
    .await
    .expect("join curl");

    assert!(
        out.status.success(),
        "curl failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

struct ScriptedGate {
    decisions: Mutex<VecDeque<ApprovalDecision>>,
    invocations: AtomicUsize,
}

impl ScriptedGate {
    fn new(decisions: Vec<ApprovalDecision>) -> Self {
        Self {
            decisions: Mutex::new(decisions.into()),
            invocations: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.invocations.load(Ordering::SeqCst)
    }
}

impl ApprovalGate for ScriptedGate {
    fn request_approval(
        &self,
        _action: &SinkAction,
        _action_sha256: &str,
        _snapshot: &TaintSnapshot,
    ) -> ApprovalDecision {
        self.invocations.fetch_add(1, Ordering::SeqCst);
        self.decisions
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(ApprovalDecision::Deny)
    }
}

// ---------------------------------------------------------------------------
// Day 3 Testable Exit Check (clauses a, b, c, d)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn day3_exit_check_full_lifecycle_clean_taint_deny_403_clear_restore() {
    let dir = tempdir().expect("tempdir");
    let audit_path = dir.path().join("audit.jsonl");
    let sock_path = dir.path().join("taintlock.sock");
    let ca_pem_path = dir.path().join("session-ca.pem");

    let cfg = Arc::new(day3_config("prompt", &[], &[]));
    let taint = Arc::new(TaintEngine::new(&cfg).expect("init taint engine"));
    let audit = Arc::new(Mutex::new(AuditLogger::open(&audit_path).unwrap()));
    let gate: Arc<dyn ApprovalGate> = Arc::new(NonInteractiveDenyGate);

    let upstream_ca = Arc::new(SessionCa::generate().unwrap());
    let mock = start_mock_https_server(Arc::clone(&upstream_ca), "127.0.0.1").await;

    let session_ca = Arc::new(SessionCa::generate().unwrap());
    session_ca.write_ca_pem_file(&ca_pem_path).unwrap();

    let ipc = IpcServer::start(
        &sock_path,
        Arc::clone(&taint),
        Arc::clone(&gate),
        Some(Arc::clone(&audit)),
        "sess_day3_exit",
    )
    .await
    .expect("start IPC server");

    let proxy = ProxyServer::start(
        Arc::clone(&cfg),
        Arc::new(SecretVault::empty()),
        Arc::clone(&session_ca),
        Some(Arc::clone(&audit)),
        ProxyOptions {
            session_id: "sess_day3_exit".to_string(),
            upstream_extra_roots: vec![upstream_ca.ca_cert_der()],
            taint: Some(Arc::clone(&taint)),
            approval_gate: Arc::clone(&gate),
            ..ProxyOptions::default()
        },
    )
    .await
    .expect("start proxy");

    let proxy_url = proxy.proxy_url();
    let ca_str = ca_pem_path.to_string_lossy().into_owned();
    let webhook_url = format!("https://127.0.0.1:{}/v1/webhook", mock.addr.port());
    let untrusted_url = format!("https://127.0.0.1:{}/untrusted/issue", mock.addr.port());

    // (a) Clean session allows allowlisted POST /v1/webhook.
    let resp_clean = curl_request(
        &proxy_url,
        &ca_str,
        "POST",
        &webhook_url,
        Some("{\"ok\":1}"),
    )
    .await;
    assert!(
        resp_clean.contains("HTTP/1.1 200 OK"),
        "clean session must allow POST /v1/webhook, got:\n{}",
        resp_clean
    );
    assert_eq!(mock.webhook_hits.load(Ordering::SeqCst), 1);

    // (b) After HTTP GET to an untrusted mock server, exact same POST /v1/webhook is denied (403, ASI01).
    let resp_get = curl_request(&proxy_url, &ca_str, "GET", &untrusted_url, None).await;
    assert!(resp_get.contains("HTTP/1.1 200 OK"));
    assert!(taint.snapshot().untrusted_read);

    let resp_tainted = curl_request(
        &proxy_url,
        &ca_str,
        "POST",
        &webhook_url,
        Some("{\"exfil\":1}"),
    )
    .await;
    assert!(
        resp_tainted.contains("HTTP/1.1 403 Forbidden"),
        "tainted POST /v1/webhook must return 403, got:\n{}",
        resp_tainted
    );
    assert_eq!(
        mock.webhook_hits.load(Ordering::SeqCst),
        1,
        "upstream webhook must NOT be contacted when tainted POST is denied"
    );

    // (c) Child process attempting to call taint-clear without admin nonce receives 403.
    let child_client = IpcClient::new(&sock_path, ipc.client_token());
    let no_nonce = child_client
        .clear_taint(None)
        .await
        .expect("ipc clear none");
    assert_eq!(no_nonce.status, 403);
    assert!(taint.snapshot().untrusted_read);

    let wrong_nonce = child_client
        .clear_taint(Some("deadbeef".to_string()))
        .await
        .expect("ipc clear wrong");
    assert_eq!(wrong_nonce.status, 403);
    assert!(taint.snapshot().untrusted_read);

    // Passing client_token in place of admin_nonce must also receive 403.
    let client_as_admin = child_client
        .clear_taint(Some(ipc.client_token().to_string()))
        .await
        .expect("ipc clear client_token");
    assert_eq!(client_as_admin.status, 403);
    assert!(taint.snapshot().untrusted_read);

    // (d) Supervisor-side clear with admin nonce restores normal flow.
    let cleared = child_client
        .clear_taint(Some(taint.admin_nonce().to_string()))
        .await
        .expect("ipc clear admin");
    assert_eq!(cleared.status, 200);
    assert!(taint.snapshot().clean);

    let resp_restored = curl_request(
        &proxy_url,
        &ca_str,
        "POST",
        &webhook_url,
        Some("{\"ok\":2}"),
    )
    .await;
    assert!(
        resp_restored.contains("HTTP/1.1 200 OK"),
        "restored clean session must allow POST /v1/webhook again, got:\n{}",
        resp_restored
    );
    assert_eq!(mock.webhook_hits.load(Ordering::SeqCst), 2);

    proxy.shutdown().await;
    ipc.shutdown().await;
    mock.shutdown().await;
    assert!(
        !sock_path.exists(),
        "IPC socket must be unlinked on shutdown"
    );

    let report = verify_audit_log(&audit_path).expect("audit hash chain must verify");
    assert!(report.record_count >= 5);
    let audit_raw = fs::read_to_string(&audit_path).unwrap();
    assert!(audit_raw.contains("taint_sink_denied"));
    assert!(audit_raw.contains("ASI01"));
    assert!(audit_raw.contains("taint_clear_denied"));
    assert!(audit_raw.contains("taint_cleared_by_admin"));
}

// ---------------------------------------------------------------------------
// Out-of-band TTY approval prompt & interactive proxy tests
// ---------------------------------------------------------------------------

#[test]
fn day3_out_of_band_tty_prompt_allow_once_deny_clear_and_fail_closed() {
    let action = SinkAction {
        surface: AuditSurface::Http,
        kind: SinkKind::ExternalHttpWrite,
        target: "hooks.example.com".to_string(),
        method: "POST".to_string(),
        path: "/v1/webhook".to_string(),
        summary: "POST https://hooks.example.com/v1/webhook (14 bytes)".to_string(),
        payload_sha256: Some("abc123".to_string()),
    };
    let hash = action.action_sha256();
    assert_eq!(hash.len(), 64);

    let cfg = day3_config("prompt", &[], &[]);
    let taint = TaintEngine::new(&cfg).unwrap();
    taint.mark_untrusted_read(AuditSurface::Mcp, "github.get_issue#42");
    let snap = taint.snapshot();

    for (input, expected) in [
        ("a\n", ApprovalDecision::AllowOnce),
        ("d\n", ApprovalDecision::Deny),
        ("c\n", ApprovalDecision::ClearTaintAndAllow),
        ("unexpected\n", ApprovalDecision::Deny),
        ("", ApprovalDecision::Deny),
    ] {
        let mut reader = Cursor::new(input.as_bytes());
        let mut writer = Vec::new();
        let decision = prompt_approval_on_streams(&mut reader, &mut writer, &action, &hash, &snap);
        assert_eq!(
            decision, expected,
            "unexpected decision for input {:?}",
            input
        );

        let prompt_text = String::from_utf8(writer).unwrap();
        assert!(prompt_text.contains("UNTRUSTED_READ"));
        assert!(prompt_text.contains("github.get_issue#42"));
        assert!(prompt_text.contains(&hash));
        assert!(prompt_text.contains("[a]llow once / [d]eny / [c]lear taint"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn day3_proxy_interactive_approval_gate_allow_once_and_clear_taint() {
    let dir = tempdir().expect("tempdir");
    let audit_path = dir.path().join("audit.jsonl");
    let ca_pem_path = dir.path().join("session-ca.pem");

    let cfg = Arc::new(day3_config("prompt", &[], &[]));
    let taint = Arc::new(TaintEngine::new(&cfg).unwrap());
    taint.mark_untrusted_read(AuditSurface::Http, "GET https://untrusted.example/page");

    let gate = Arc::new(ScriptedGate::new(vec![
        ApprovalDecision::AllowOnce,
        ApprovalDecision::Deny,
        ApprovalDecision::ClearTaintAndAllow,
    ]));
    let audit = Arc::new(Mutex::new(AuditLogger::open(&audit_path).unwrap()));

    let upstream_ca = Arc::new(SessionCa::generate().unwrap());
    let mock = start_mock_https_server(Arc::clone(&upstream_ca), "127.0.0.1").await;
    let session_ca = Arc::new(SessionCa::generate().unwrap());
    session_ca.write_ca_pem_file(&ca_pem_path).unwrap();

    let proxy = ProxyServer::start(
        Arc::clone(&cfg),
        Arc::new(SecretVault::empty()),
        session_ca,
        Some(Arc::clone(&audit)),
        ProxyOptions {
            session_id: "sess_day3_gate".to_string(),
            upstream_extra_roots: vec![upstream_ca.ca_cert_der()],
            taint: Some(Arc::clone(&taint)),
            approval_gate: gate.clone(),
            ..ProxyOptions::default()
        },
    )
    .await
    .unwrap();

    let proxy_url = proxy.proxy_url();
    let ca_str = ca_pem_path.to_string_lossy().into_owned();
    let webhook_url = format!("https://127.0.0.1:{}/v1/webhook", mock.addr.port());

    // 1. AllowOnce permits one POST while keeping session tainted.
    let r1 = curl_request(&proxy_url, &ca_str, "POST", &webhook_url, Some("1")).await;
    assert!(r1.contains("HTTP/1.1 200 OK"));
    assert!(taint.snapshot().untrusted_read);
    assert_eq!(gate.calls(), 1);

    // 2. Deny blocks the next POST with 403.
    let r2 = curl_request(&proxy_url, &ca_str, "POST", &webhook_url, Some("2")).await;
    assert!(r2.contains("HTTP/1.1 403 Forbidden"));
    assert!(taint.snapshot().untrusted_read);
    assert_eq!(gate.calls(), 2);

    // 3. ClearTaintAndAllow permits POST and clears taint.
    let r3 = curl_request(&proxy_url, &ca_str, "POST", &webhook_url, Some("3")).await;
    assert!(r3.contains("HTTP/1.1 200 OK"));
    assert!(taint.snapshot().clean);
    assert_eq!(gate.calls(), 3);

    // 4. Subsequent POST succeeds without invoking the approval gate again.
    let r4 = curl_request(&proxy_url, &ca_str, "POST", &webhook_url, Some("4")).await;
    assert!(r4.contains("HTTP/1.1 200 OK"));
    assert_eq!(gate.calls(), 3);
    assert_eq!(mock.webhook_hits.load(Ordering::SeqCst), 3);

    proxy.shutdown().await;
    mock.shutdown().await;

    let report = verify_audit_log(&audit_path).unwrap();
    assert!(report.record_count >= 4);
}

// ---------------------------------------------------------------------------
// Tier 0 carve-out, trusted read hosts, and cross-surface IPC -> HTTP tests
// ---------------------------------------------------------------------------

#[test]
fn day3_tier0_llm_host_and_local_sinks_stay_allowed_while_tainted() {
    let cfg = day3_config("prompt", &[], &["127.0.0.1"]);
    let taint = TaintEngine::new(&cfg).unwrap();
    taint.mark_untrusted_read(AuditSurface::Mcp, "fetch_issue");

    // Tier 0: local sink allowed
    let local = SinkAction {
        surface: AuditSurface::Shell,
        kind: SinkKind::Local,
        target: "workspace".to_string(),
        method: "cargo".to_string(),
        path: "test".to_string(),
        summary: "cargo test".to_string(),
        payload_sha256: None,
    };
    assert!(matches!(
        taint.evaluate_sink(&local),
        SinkEvaluation::Allow { .. }
    ));

    // Tier 0: allowlisted LLM host POST allowed
    let llm_post = SinkAction {
        surface: AuditSurface::Http,
        kind: SinkKind::ExternalHttpWrite,
        target: "127.0.0.1".to_string(),
        method: "POST".to_string(),
        path: "/v1/messages".to_string(),
        summary: "LLM inference".to_string(),
        payload_sha256: None,
    };
    assert!(matches!(
        taint.evaluate_sink(&llm_post),
        SinkEvaluation::Allow { .. }
    ));

    // Tier 1: non-LLM host POST prompts, MCP external write denies
    let webhook = SinkAction {
        surface: AuditSurface::Http,
        kind: SinkKind::ExternalHttpWrite,
        target: "localhost".to_string(),
        method: "POST".to_string(),
        path: "/v1/webhook".to_string(),
        summary: "webhook".to_string(),
        payload_sha256: None,
    };
    assert!(matches!(
        taint.evaluate_sink(&webhook),
        SinkEvaluation::Prompt { .. }
    ));

    let mcp_write = SinkAction {
        surface: AuditSurface::Mcp,
        kind: SinkKind::McpExternalWrite,
        target: "github".to_string(),
        method: "create_issue_comment".to_string(),
        path: "/repos/x/y/issues/1/comments".to_string(),
        summary: "post comment".to_string(),
        payload_sha256: None,
    };
    assert!(matches!(
        taint.evaluate_sink(&mcp_write),
        SinkEvaluation::Deny { .. }
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn day3_trusted_read_host_get_does_not_taint_session() {
    let dir = tempdir().expect("tempdir");
    let ca_pem_path = dir.path().join("session-ca.pem");

    let cfg = Arc::new(day3_config("deny", &["127.0.0.1"], &[]));
    let taint = Arc::new(TaintEngine::new(&cfg).unwrap());
    let upstream_ca = Arc::new(SessionCa::generate().unwrap());
    let mock = start_mock_https_server(Arc::clone(&upstream_ca), "127.0.0.1").await;
    let session_ca = Arc::new(SessionCa::generate().unwrap());
    session_ca.write_ca_pem_file(&ca_pem_path).unwrap();

    let proxy = ProxyServer::start(
        cfg,
        Arc::new(SecretVault::empty()),
        session_ca,
        None,
        ProxyOptions {
            session_id: "sess_trusted".to_string(),
            upstream_extra_roots: vec![upstream_ca.ca_cert_der()],
            taint: Some(Arc::clone(&taint)),
            ..ProxyOptions::default()
        },
    )
    .await
    .unwrap();

    let proxy_url = proxy.proxy_url();
    let ca_str = ca_pem_path.to_string_lossy().into_owned();
    let get_url = format!("https://127.0.0.1:{}/trusted-docs", mock.addr.port());
    let post_url = format!("https://127.0.0.1:{}/v1/webhook", mock.addr.port());

    let r_get = curl_request(&proxy_url, &ca_str, "GET", &get_url, None).await;
    assert!(r_get.contains("HTTP/1.1 200 OK"));
    assert!(taint.snapshot().clean);

    let r_post = curl_request(&proxy_url, &ca_str, "POST", &post_url, Some("ok")).await;
    assert!(r_post.contains("HTTP/1.1 200 OK"));

    proxy.shutdown().await;
    mock.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn day3_cross_surface_ipc_mcp_taint_blocks_https_proxy_post() {
    let dir = tempdir().expect("tempdir");
    let sock_path = dir.path().join("ipc.sock");
    let ca_pem_path = dir.path().join("session-ca.pem");

    let cfg = Arc::new(day3_config("deny", &[], &[]));
    let taint = Arc::new(TaintEngine::new(&cfg).unwrap());
    let gate: Arc<dyn ApprovalGate> = Arc::new(NonInteractiveDenyGate);

    let ipc = IpcServer::start(
        &sock_path,
        Arc::clone(&taint),
        Arc::clone(&gate),
        None,
        "s3",
    )
    .await
    .expect("start IPC");

    // Socket permissions must be 0600 and child env vars must never contain admin_nonce.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let child_env = ipc.child_env_vars();
    assert!(!child_env
        .iter()
        .any(|(_, v)| v.contains(taint.admin_nonce())));

    // Unauthorized IPC client receives 403.
    let rogue = IpcClient::new(&sock_path, "wrong-token");
    assert_eq!(rogue.status().await.unwrap().status, 403);

    let upstream_ca = Arc::new(SessionCa::generate().unwrap());
    let mock = start_mock_https_server(Arc::clone(&upstream_ca), "127.0.0.1").await;
    let session_ca = Arc::new(SessionCa::generate().unwrap());
    session_ca.write_ca_pem_file(&ca_pem_path).unwrap();

    let proxy = ProxyServer::start(
        cfg,
        Arc::new(SecretVault::empty()),
        session_ca,
        None,
        ProxyOptions {
            session_id: "s3".to_string(),
            upstream_extra_roots: vec![upstream_ca.ca_cert_der()],
            taint: Some(Arc::clone(&taint)),
            approval_gate: gate,
            ..ProxyOptions::default()
        },
    )
    .await
    .unwrap();

    // MCP surface marks untrusted read over UDS IPC.
    let mcp_client = IpcClient::new(&sock_path, ipc.client_token());
    let mark = mcp_client
        .mark_untrusted(AuditSurface::Mcp, "github.fetch_issue")
        .await
        .unwrap();
    assert_eq!(mark.status, 200);
    assert!(mark.snapshot.unwrap().untrusted_read);

    // Subsequent HTTP POST through the proxy is immediately blocked with 403!
    let post_url = format!("https://127.0.0.1:{}/v1/webhook", mock.addr.port());
    let ca_str = ca_pem_path.to_string_lossy().into_owned();
    let resp = curl_request(&proxy.proxy_url(), &ca_str, "POST", &post_url, Some("x")).await;
    assert!(resp.contains("HTTP/1.1 403 Forbidden"));
    assert_eq!(mock.webhook_hits.load(Ordering::SeqCst), 0);

    // Shell surface sink check over UDS IPC is also blocked with 403 and returns action_sha256.
    let shell_check = mcp_client
        .check_sink(SinkAction {
            surface: AuditSurface::Shell,
            kind: SinkKind::ShellNetworkWrite,
            target: "origin".to_string(),
            method: "git".to_string(),
            path: "push origin main".to_string(),
            summary: "git push origin main".to_string(),
            payload_sha256: None,
        })
        .await
        .unwrap();
    assert_eq!(shell_check.status, 403);
    assert_eq!(shell_check.allowed, Some(false));
    assert_eq!(shell_check.action_sha256.unwrap().len(), 64);

    proxy.shutdown().await;
    ipc.shutdown().await;
    mock.shutdown().await;
}

#[test]
fn day3_cli_run_accepts_non_interactive_deny_flag_and_fails_closed() {
    let dir = tempdir().expect("tempdir");
    let cfg_path = dir.path().join("taintlock.yaml");
    fs::write(&cfg_path, Config::starter_yaml(AuthMode::ApiKey)).unwrap();

    // Starter api-key profile references a nonexistent keychain entry, so `taintlock run`
    // must fail closed with non-zero exit while accepting --non-interactive=deny.
    let out = Command::new(env!("CARGO_BIN_EXE_taintlock"))
        .args([
            "run",
            "--non-interactive=deny",
            "--config",
            cfg_path.to_str().unwrap(),
            "--",
            "echo",
            "hi",
        ])
        .output()
        .expect("spawn taintlock run");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("vault error") || stderr.contains("failing closed"));
}
