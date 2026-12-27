use std::fs;
use std::io::{BufRead, BufReader as StdBufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use taintlock::audit::{verify_audit_log, AuditLogger};
use taintlock::ca::SessionCa;
use taintlock::config::Config;
use taintlock::proxy::{ProxyOptions, ProxyServer};
use taintlock::taint::TaintEngine;
use taintlock::vault::{HostSecretBackend, SecretVault};

const HARDENING_SECRET: &str = "sk_test_day7_hardening_secret_554433";

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_taintlock")
}

struct UploadMockServer {
    addr: SocketAddr,
    received_bytes: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl UploadMockServer {
    async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

async fn start_upload_mock_https(upstream_ca: Arc<SessionCa>) -> UploadMockServer {
    let server_cfg = upstream_ca.server_config_for_host("127.0.0.1").unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received_bytes = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(AtomicUsize::new(0));
    let recv_clone = Arc::clone(&received_bytes);
    let reqs_clone = Arc::clone(&requests);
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
                    let recv = Arc::clone(&recv_clone);
                    let reqs = Arc::clone(&reqs_clone);
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else { return };
                        let mut reader = BufReader::new(tls);
                        let mut req_line = String::new();
                        if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                            return;
                        }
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
                        let mut body = vec![0u8; content_len];
                        if content_len > 0 {
                            let _ = reader.read_exact(&mut body).await;
                        }
                        reqs.fetch_add(1, Ordering::SeqCst);
                        recv.store(body.len(), Ordering::SeqCst);
                        let reply = format!("uploaded={}\n", body.len());
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            reply.len(),
                            reply
                        );
                        let mut stream = reader.into_inner();
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.flush().await;
                    });
                }
            }
        }
    });

    UploadMockServer {
        addr,
        received_bytes,
        requests,
        shutdown_tx,
        task,
    }
}

fn minimal_loopback_config(workspace: &Path, env_path: &Path, audit_path: &Path) -> Config {
    let yaml = format!(
        r#"version: 1
profile:
  name: day7-hardening
  auth_mode: api-key
egress:
  intercept_hosts:
    - 127.0.0.1
  tunnel_hosts: []
  llm_hosts: []
secrets:
  - name: STRIPE_KEY
    source:
      type: env_file
      path: "{}"
      key: STRIPE_KEY
    inject:
      - host: 127.0.0.1
        methods: [POST]
        path_prefix: /v1/
        header: Authorization
        prefix: "Bearer "
taint:
  on_untrusted_read:
    external_write: deny
    mcp_external_write: deny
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
mcp_servers: []
audit:
  path: "{}"
  fail_closed: true
"#,
        env_path.display(),
        workspace.display(),
        audit_path.display()
    );
    Config::from_yaml_str(&yaml).unwrap()
}

// ---------------------------------------------------------------------------
// 1. Large HTTP upload (within limit succeeds; exceeding limit returns 413)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn day7_large_http_upload_and_413_limit_enforcement() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let dir = tempdir().unwrap();
        let workspace = dir.path().join("ws");
        let env_file = dir.path().join("vault.env");
        let audit_path = dir.path().join("audit.jsonl");
        let ca_pem_path = dir.path().join("ca.pem");
        fs::create_dir_all(&workspace).unwrap();
        fs::write(&env_file, format!("STRIPE_KEY='{}'\n", HARDENING_SECRET)).unwrap();

        let cfg = Arc::new(minimal_loopback_config(&workspace, &env_file, &audit_path));
        let backend = HostSecretBackend::new(dir.path());
        let vault = Arc::new(SecretVault::load_from_config(&cfg, &backend).unwrap());
        let upstream_ca = Arc::new(SessionCa::generate().unwrap());
        let mock = start_upload_mock_https(Arc::clone(&upstream_ca)).await;
        let session_ca = Arc::new(SessionCa::generate().unwrap());
        session_ca.write_ca_pem_file(&ca_pem_path).unwrap();
        let audit = Arc::new(Mutex::new(AuditLogger::open(&audit_path).unwrap()));

        let proxy = ProxyServer::start(
            cfg,
            vault,
            session_ca,
            Some(audit),
            ProxyOptions {
                session_id: "sess_day7_upload".to_string(),
                upstream_extra_roots: vec![upstream_ca.ca_cert_der()],
                max_request_body_bytes: 256 * 1024,
                ..ProxyOptions::default()
            },
        )
        .await
        .unwrap();

        // 128 KiB upload succeeds cleanly.
        let ok_payload_path = dir.path().join("upload_128k.bin");
        fs::write(&ok_payload_path, vec![b'A'; 128 * 1024]).unwrap();

        let proxy_url = proxy.proxy_url();
        let ca_str = ca_pem_path.to_string_lossy().into_owned();
        let url = format!("https://127.0.0.1:{}/v1/upload", mock.addr.port());
        let p1 = ok_payload_path.clone();
        let (pu1, ca1, u1) = (proxy_url.clone(), ca_str.clone(), url.clone());
        let out_ok = tokio::task::spawn_blocking(move || {
            Command::new("curl")
                .env("HTTPS_PROXY", &pu1)
                .env("NO_PROXY", "")
                .env("no_proxy", "")
                .env("CURL_CA_BUNDLE", &ca1)
                .args([
                    "-sS",
                    "-i",
                    "--max-time",
                    "10",
                    "--http1.1",
                    "-X",
                    "POST",
                    "--data-binary",
                    &format!("@{}", p1.display()),
                    &u1,
                ])
                .output()
                .unwrap()
        })
        .await
        .unwrap();

        let text_ok = String::from_utf8_lossy(&out_ok.stdout);
        assert!(text_ok.contains("HTTP/1.1 200 OK"), "got:\n{}", text_ok);
        assert!(text_ok.contains("uploaded=131072"), "got:\n{}", text_ok);
        assert_eq!(mock.received_bytes.load(Ordering::SeqCst), 128 * 1024);

        // 300 KiB upload (> 256 KiB cap) returns 413 Payload Too Large cleanly.
        let big_payload_path = dir.path().join("upload_300k.bin");
        fs::write(&big_payload_path, vec![b'B'; 300 * 1024]).unwrap();
        let p2 = big_payload_path.clone();
        let out_413 = tokio::task::spawn_blocking(move || {
            Command::new("curl")
                .env("HTTPS_PROXY", &proxy_url)
                .env("NO_PROXY", "")
                .env("no_proxy", "")
                .env("CURL_CA_BUNDLE", &ca_str)
                .args([
                    "-sS",
                    "-i",
                    "--max-time",
                    "10",
                    "--http1.1",
                    "-H",
                    "Expect:",
                    "-X",
                    "POST",
                    "--data-binary",
                    &format!("@{}", p2.display()),
                    &url,
                ])
                .output()
                .unwrap()
        })
        .await
        .unwrap();

        // The proxy answers 413 and closes while curl may still be sending the body. Depending on
        // timing, curl either prints the 413 response or fails with a send/reset error and prints
        // only the CONNECT line. Both are a clean rejection. The audit assertion below proves the
        // proxy enforced the limit in either case.
        let text_413 = String::from_utf8_lossy(&out_413.stdout);
        let stderr_413 = String::from_utf8_lossy(&out_413.stderr);
        assert!(
            text_413.contains("HTTP/1.1 413 Payload Too Large") || !out_413.status.success(),
            "expected 413 Payload Too Large or a curl transfer failure, got:\nstdout:\n{}\nstderr:\n{}",
            text_413,
            stderr_413
        );
        assert!(
            !text_413.contains("uploaded="),
            "oversized upload must not reach the upstream, got:\n{}",
            text_413
        );
        assert_eq!(mock.requests.load(Ordering::SeqCst), 1);

        proxy.shutdown().await;
        mock.shutdown().await;
        verify_audit_log(&audit_path).expect("audit chain verifies");
        assert!(fs::read_to_string(&audit_path)
            .unwrap()
            .contains("http_body_too_large"));
    })
    .await
    .expect("large upload test timed out");
}

// ---------------------------------------------------------------------------
// 2. WebSocket Upgrade on intercepted host fails closed with 501 + audit
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn day7_websocket_upgrade_rejected_cleanly_with_501_and_audit() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let dir = tempdir().unwrap();
        let workspace = dir.path().join("ws");
        let env_file = dir.path().join("vault.env");
        let audit_path = dir.path().join("audit.jsonl");
        let ca_pem_path = dir.path().join("ca.pem");
        fs::create_dir_all(&workspace).unwrap();
        fs::write(&env_file, format!("STRIPE_KEY='{}'\n", HARDENING_SECRET)).unwrap();

        let cfg = Arc::new(minimal_loopback_config(&workspace, &env_file, &audit_path));
        let upstream_ca = Arc::new(SessionCa::generate().unwrap());
        let mock = start_upload_mock_https(Arc::clone(&upstream_ca)).await;
        let session_ca = Arc::new(SessionCa::generate().unwrap());
        session_ca.write_ca_pem_file(&ca_pem_path).unwrap();
        let audit = Arc::new(Mutex::new(AuditLogger::open(&audit_path).unwrap()));

        let proxy = ProxyServer::start(
            cfg,
            Arc::new(SecretVault::empty()),
            session_ca,
            Some(audit),
            ProxyOptions {
                session_id: "sess_day7_ws".to_string(),
                upstream_extra_roots: vec![upstream_ca.ca_cert_der()],
                ..ProxyOptions::default()
            },
        )
        .await
        .unwrap();

        let proxy_url = proxy.proxy_url();
        let ca_str = ca_pem_path.to_string_lossy().into_owned();
        let url = format!("https://127.0.0.1:{}/ws", mock.addr.port());

        let out = tokio::task::spawn_blocking(move || {
            Command::new("curl")
                .env("HTTPS_PROXY", &proxy_url)
                .env("NO_PROXY", "")
                .env("no_proxy", "")
                .env("CURL_CA_BUNDLE", &ca_str)
                .args([
                    "-sS",
                    "-i",
                    "--max-time",
                    "10",
                    "--http1.1",
                    "-H",
                    "Connection: Upgrade",
                    "-H",
                    "Upgrade: websocket",
                    "-H",
                    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
                    "-H",
                    "Sec-WebSocket-Version: 13",
                    &url,
                ])
                .output()
                .unwrap()
        })
        .await
        .unwrap();

        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains("HTTP/1.1 501 Not Implemented"),
            "expected 501 Not Implemented on WebSocket Upgrade, got:\n{}",
            text
        );
        assert!(text.contains("tunnel_hosts"), "got:\n{}", text);
        assert_eq!(mock.requests.load(Ordering::SeqCst), 0);

        proxy.shutdown().await;
        mock.shutdown().await;
        verify_audit_log(&audit_path).expect("audit chain verifies");
        assert!(fs::read_to_string(&audit_path)
            .unwrap()
            .contains("http_upgrade_denied"));
    })
    .await
    .expect("websocket upgrade test timed out");
}

// ---------------------------------------------------------------------------
// 3. SIGTERM graceful cleanup leaves ZERO stray CA certs or Unix sockets
// ---------------------------------------------------------------------------

#[test]
fn day7_sigterm_cleans_up_temp_ca_and_unix_socket_with_zero_stray_files() {
    let dir = tempdir().unwrap();
    let workspace = dir.path().join("ws");
    let fake_home = dir.path().join("home");
    let env_file = dir.path().join("vault.env");
    let cfg_path = dir.path().join("taintlock.yaml");
    let audit_path = dir.path().join("audit.jsonl");

    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&fake_home).unwrap();
    fs::write(&env_file, format!("STRIPE_KEY='{}'\n", HARDENING_SECRET)).unwrap();

    let cfg = minimal_loopback_config(&workspace, &env_file, &audit_path);
    fs::write(&cfg_path, serde_yaml::to_string(&cfg).unwrap()).unwrap();

    let mut child = Command::new(bin_path())
        .env("HOME", &fake_home)
        .args([
            "run",
            "--non-interactive=deny",
            "--timeout-secs",
            "20",
            "--config",
            cfg_path.to_str().unwrap(),
            "--audit",
            audit_path.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            "printf 'READY|%s|%s\\n' \"$SSL_CERT_FILE\" \"$TAINTLOCK_IPC_SOCK\"; sleep 30",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn taintlock run");

    let pid = child.id();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = StdBufReader::new(stdout);
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let ready_deadline = Instant::now() + Duration::from_secs(10);
    let ready_line = loop {
        let remaining = ready_deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for READY line from taintlock run"
        );
        let line = rx
            .recv_timeout(remaining)
            .expect("timed out waiting for READY line from taintlock run");
        if line.trim().starts_with("READY|") {
            break line;
        }
    };
    let trimmed = ready_line.trim();
    let parts: Vec<&str> = trimmed.split('|').collect();
    assert_eq!(parts.len(), 3, "unexpected READY line: {:?}", trimmed);
    assert_eq!(parts[0], "READY");

    let ca_path = PathBuf::from(parts[1]);
    let sock_path = PathBuf::from(parts[2]);
    let session_dir = ca_path.parent().unwrap().to_path_buf();

    assert!(ca_path.exists(), "temp CA PEM must exist while running");
    assert!(
        sock_path.exists(),
        "IPC UDS socket must exist while running"
    );

    // Send SIGTERM to taintlock supervisor.
    let kill_bin = if Path::new("/bin/kill").exists() {
        "/bin/kill"
    } else {
        "kill"
    };
    let kill_status = Command::new(kill_bin)
        .args(["-TERM", &pid.to_string()])
        .status()
        .expect("send SIGTERM");
    assert!(kill_status.success());

    let deadline = Instant::now() + Duration::from_secs(5);
    let exit_status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("taintlock did not exit within 5s after SIGTERM");
        }
        std::thread::sleep(Duration::from_millis(10));
    };

    assert_eq!(
        exit_status.code(),
        Some(143),
        "expected exit code 143 on SIGTERM, got {:?}",
        exit_status
    );
    assert!(
        !ca_path.exists(),
        "temp CA cert {} must be removed on SIGTERM",
        ca_path.display()
    );
    assert!(
        !sock_path.exists(),
        "IPC socket {} must be removed on SIGTERM",
        sock_path.display()
    );
    assert!(
        !session_dir.exists(),
        "session dir {} must be removed on SIGTERM",
        session_dir.display()
    );

    // Verify `taintlock audit verify` passes cleanly via CLI and records session_interrupted.
    let verify_out = Command::new(bin_path())
        .args(["audit", "verify", audit_path.to_str().unwrap()])
        .output()
        .expect("run audit verify");
    assert!(
        verify_out.status.success(),
        "audit verify failed after SIGTERM: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let audit_raw = fs::read_to_string(&audit_path).unwrap();
    assert!(audit_raw.contains("session_interrupted"));
    assert!(!audit_raw.contains(HARDENING_SECRET));
}

// ---------------------------------------------------------------------------
// 4. Zero secret or admin_nonce leakage in Debug formatting
// ---------------------------------------------------------------------------

#[test]
fn day7_zero_secret_leakage_in_debug_representations() {
    let dir = tempdir().unwrap();
    let workspace = dir.path().join("ws");
    let env_file = dir.path().join("vault.env");
    let audit_path = dir.path().join("audit.jsonl");
    fs::create_dir_all(&workspace).unwrap();
    fs::write(&env_file, format!("STRIPE_KEY='{}'\n", HARDENING_SECRET)).unwrap();

    let cfg = minimal_loopback_config(&workspace, &env_file, &audit_path);
    let backend = HostSecretBackend::new(dir.path());
    let vault = SecretVault::load_from_config(&cfg, &backend).unwrap();
    let handle = vault.handle_for("STRIPE_KEY").unwrap().to_string();
    let auth_req = vault
        .authorize_and_rewrite_request(
            "127.0.0.1",
            "POST",
            "/v1/charge",
            &[("Authorization".to_string(), format!("Bearer {}", handle))],
            b"{}",
        )
        .unwrap();
    let taint = TaintEngine::new(&cfg).unwrap();
    let ca = SessionCa::generate().unwrap();
    let opts = ProxyOptions::default();

    let dumps = [
        format!("{:?}", vault),
        format!("{:?}", vault.scrub_rules()),
        format!("{:?}", auth_req),
        format!("{:?}", taint),
        format!("{:?}", ca),
        format!("{:?}", opts),
    ];

    for dump in &dumps {
        assert!(
            !dump.contains(HARDENING_SECRET),
            "Debug output leaked real secret: {}",
            dump
        );
        assert!(
            !dump.contains(taint.admin_nonce()),
            "Debug output leaked supervisor admin_nonce: {}",
            dump
        );
    }
}
