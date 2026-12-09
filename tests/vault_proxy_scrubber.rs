use std::fs;
use std::net::SocketAddr;
use std::process::Command;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE};
use base64::Engine;
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use taintlock::audit::{verify_audit_log, AuditLogger};
use taintlock::ca::SessionCa;
use taintlock::config::Config;
use taintlock::proxy::{ProxyOptions, ProxyServer};
use taintlock::scrubber::{ScrubRuleSet, SlidingWindowScrubber};
use taintlock::vault::{HostSecretBackend, SecretVault, HANDLE_LEN, HANDLE_PREFIX};

const TEST_STRIPE_SECRET: &str = "sk_test_taintlock+99/42=demo\"key";
const TEST_KEYCHAIN_SECRET: &str = "ant_keychain_fixture_77889900aabb";

#[derive(Debug, Clone)]
struct CapturedUpstreamRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

struct MockHttpsServer {
    addr: SocketAddr,
    captured: Arc<Mutex<Vec<CapturedUpstreamRequest>>>,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl MockHttpsServer {
    async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

async fn start_mock_https_echo_server(
    upstream_ca: Arc<SessionCa>,
    cert_host: &str,
    sse_secret_to_leak: String,
) -> MockHttpsServer {
    let server_cfg = upstream_ca
        .server_config_for_host(cert_host)
        .expect("mint mock server leaf cert");
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock https server");
    let addr = listener.local_addr().expect("mock server addr");
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_clone = Arc::clone(&captured);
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
                    let captured = Arc::clone(&captured_clone);
                    let sse_secret = sse_secret_to_leak.clone();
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

                        let mut headers = Vec::new();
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
                                let name = k.trim().to_string();
                                let val = v.trim().to_string();
                                if name.eq_ignore_ascii_case("content-length") {
                                    content_len = val.parse().unwrap_or(0);
                                }
                                headers.push((name, val));
                            }
                        }

                        let mut body = vec![0u8; content_len];
                        if content_len > 0 {
                            let _ = reader.read_exact(&mut body).await;
                        }

                        let auth_token = headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                            .map(|(_, v)| v.strip_prefix("Bearer ").unwrap_or(v).to_string())
                            .unwrap_or_default();

                        if let Ok(mut guard) = captured.lock() {
                            guard.push(CapturedUpstreamRequest {
                                method: method.clone(),
                                path: path.clone(),
                                headers: headers.clone(),
                                body: body.clone(),
                            });
                        }

                        let mut stream = reader.into_inner();

                        if path == "/v1/sse" {
                            let resp_head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                            let _ = stream.write_all(resp_head.as_bytes()).await;
                            let _ = stream.flush().await;

                            let chunks = vec![
                                "data: event-one\n\n".to_string(),
                                format!("data: leaked={} end\n\n", sse_secret),
                                "data: event-three\n\n".to_string(),
                            ];
                            for chunk in chunks {
                                let frame = format!("{:x}\r\n{}\r\n", chunk.len(), chunk);
                                let _ = stream.write_all(frame.as_bytes()).await;
                                let _ = stream.flush().await;
                                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                            }
                            let _ = stream.write_all(b"0\r\n\r\n").await;
                            let _ = stream.flush().await;
                            return;
                        }

                        if path == "/ping" {
                            let payload = b"pong-opaque-tunnel";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                payload.len()
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            let _ = stream.write_all(payload).await;
                            let _ = stream.flush().await;
                            return;
                        }

                        // Echo the received auth token across raw, Base64, URL-encoded, JSON-escaped,
                        // response header, and deliberately chunk-split boundaries.
                        let b64_token = STANDARD.encode(auth_token.as_bytes());
                        let url_token = percent_encode_upper(auth_token.as_bytes());
                        let json_quoted =
                            serde_json::to_string(&auth_token).unwrap_or_else(|_| "\"\"".into());
                        let json_inner = &json_quoted[1..json_quoted.len() - 1];

                        let raw_mid = auth_token.len() / 2;
                        let b64_mid = b64_token.len() / 2;

                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Echo-Auth: {}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                            auth_token
                        );
                        let _ = stream.write_all(head.as_bytes()).await;
                        let _ = stream.flush().await;

                        let parts_to_send = vec![
                            format!("raw_split={}", &auth_token[..raw_mid]),
                            format!("{}|b64_split={}", &auth_token[raw_mid..], &b64_token[..b64_mid]),
                            format!("{}|url={}|json={}\n", &b64_token[b64_mid..], url_token, json_inner),
                        ];
                        for chunk in parts_to_send {
                            let frame = format!("{:x}\r\n{}\r\n", chunk.len(), chunk);
                            let _ = stream.write_all(frame.as_bytes()).await;
                            let _ = stream.flush().await;
                        }
                        let _ = stream.write_all(b"0\r\n\r\n").await;
                        let _ = stream.flush().await;
                    });
                }
            }
        }
    });

    MockHttpsServer {
        addr,
        captured,
        shutdown_tx,
        task,
    }
}

fn percent_encode_upper(input: &[u8]) -> String {
    let mut out = String::new();
    for &b in input {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{:02X}", b);
        }
    }
    out
}

fn test_proxy_config(env_path: &str) -> Config {
    let yaml = format!(
        r#"version: 1

profile:
  name: loopback-day2
  auth_mode: api-key

egress:
  intercept_hosts:
    - 127.0.0.1
  tunnel_hosts:
    - localhost
  llm_hosts: []

secrets:
  - name: STRIPE_KEY
    source:
      type: env_file
      path: "{env_path}"
      key: STRIPE_KEY
    inject:
      - host: 127.0.0.1
        methods:
          - POST
        path_prefix: /v1/charge
        header: Authorization
        prefix: "Bearer "

taint:
  on_untrusted_read:
    external_write: prompt
    mcp_external_write: deny
    mcp_exec: deny
    shell_network_write: prompt
  sensitive_paths:
    - .env
  trusted_read_hosts: []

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
    Config::from_yaml_str(&yaml).expect("valid loopback proxy config")
}

// ---------------------------------------------------------------------------
// Scrubber unit tests
// ---------------------------------------------------------------------------

#[test]
fn scrubber_redacts_raw_base64_url_and_json_encodings() {
    let rules = Arc::new(ScrubRuleSet::from_secrets([(
        "STRIPE_KEY",
        TEST_STRIPE_SECRET,
    )]));

    let b64_std = STANDARD.encode(TEST_STRIPE_SECRET.as_bytes());
    let b64_nopad = STANDARD_NO_PAD.encode(TEST_STRIPE_SECRET.as_bytes());
    let b64_url = URL_SAFE.encode(TEST_STRIPE_SECRET.as_bytes());
    let url_upper = percent_encode_upper(TEST_STRIPE_SECRET.as_bytes());
    let url_lower = url_upper.to_ascii_lowercase();
    let json_quoted = serde_json::to_string(TEST_STRIPE_SECRET).unwrap();
    let json_inner = &json_quoted[1..json_quoted.len() - 1];

    let payload = format!(
        "raw={}|b64={}|nopad={}|urlsafe={}|urlU={}|urlL={}|json={}",
        TEST_STRIPE_SECRET, b64_std, b64_nopad, b64_url, url_upper, url_lower, json_inner
    );

    let scrubbed = rules.scrub_bytes(payload.as_bytes());
    let out = String::from_utf8(scrubbed.bytes).expect("utf8");

    assert_eq!(
        out,
        "raw=[REDACTED:STRIPE_KEY]|b64=[REDACTED:STRIPE_KEY]|nopad=[REDACTED:STRIPE_KEY]|urlsafe=[REDACTED:STRIPE_KEY]|urlU=[REDACTED:STRIPE_KEY]|urlL=[REDACTED:STRIPE_KEY]|json=[REDACTED:STRIPE_KEY]"
    );
    assert_eq!(scrubbed.redacted_secrets, vec!["STRIPE_KEY"]);
}

#[test]
fn scrubber_handles_one_byte_chunk_split_boundaries() {
    let rules = Arc::new(ScrubRuleSet::from_secrets([(
        "STRIPE_KEY",
        TEST_STRIPE_SECRET,
    )]));
    let b64 = STANDARD.encode(TEST_STRIPE_SECRET.as_bytes());
    let payload = format!("start:{}:mid:{}:end", TEST_STRIPE_SECRET, b64);

    let mut scrubber = SlidingWindowScrubber::new(rules);
    let mut collected = Vec::new();
    let mut saw_redacted = false;

    for byte in payload.as_bytes() {
        let out = scrubber.push_chunk(&[*byte]);
        collected.extend_from_slice(&out.bytes);
        if out.redacted_secrets.iter().any(|s| s == "STRIPE_KEY") {
            saw_redacted = true;
        }
    }
    let tail = scrubber.finish();
    collected.extend_from_slice(&tail.bytes);
    if tail.redacted_secrets.iter().any(|s| s == "STRIPE_KEY") {
        saw_redacted = true;
    }

    let text = String::from_utf8(collected).expect("utf8");
    assert!(saw_redacted);
    assert_eq!(
        text,
        "start:[REDACTED:STRIPE_KEY]:mid:[REDACTED:STRIPE_KEY]:end"
    );
    assert!(!text.contains(TEST_STRIPE_SECRET));
    assert!(!text.contains(&b64));
}

#[test]
fn scrubber_flushes_benign_sse_events_immediately_with_zero_lag() {
    let rules = Arc::new(ScrubRuleSet::from_secrets([(
        "STRIPE_KEY",
        TEST_STRIPE_SECRET,
    )]));
    let mut scrubber = SlidingWindowScrubber::new(rules);

    let sse_event = b"data: {\"delta\":\"hello\"}\n\n";
    let out = scrubber.push_chunk(sse_event);
    assert_eq!(
        out.bytes, sse_event,
        "benign SSE event shorter than max_pattern_len must flush immediately"
    );
    assert!(out.redacted_secrets.is_empty());
}

// ---------------------------------------------------------------------------
// Vault, Keychain fixture, and Ephemeral CA tests
// ---------------------------------------------------------------------------

#[test]
fn vault_loads_env_file_and_fixture_keychain_without_printing_secrets() {
    let dir = tempdir().expect("tempdir");
    let env_file = dir.path().join(".env.secrets");
    fs::write(
        &env_file,
        format!(
            "# comment\nexport STRIPE_KEY=\"{}\"\n",
            TEST_STRIPE_SECRET.replace('"', "\\\"")
        ),
    )
    .expect("write env file");

    // Executable fixture script exercising the real HostSecretBackend::read_keychain subprocess path
    // without touching any real macOS Keychain items.
    let fake_security = dir.path().join("fake-security");
    fs::write(
        &fake_security,
        format!("#!/bin/sh\nprintf '%s\\n' '{}'\n", TEST_KEYCHAIN_SECRET),
    )
    .expect("write fixture script");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&fake_security).unwrap().permissions();
        perms.set_mode(0o700);
        fs::set_permissions(&fake_security, perms).unwrap();
    }

    let yaml = format!(
        r#"version: 1
profile:
  name: vault-fixture
  auth_mode: api-key
egress:
  intercept_hosts:
    - api.stripe.com
    - api.anthropic.com
  tunnel_hosts: []
  llm_hosts:
    - api.anthropic.com
secrets:
  - name: STRIPE_KEY
    source:
      type: env_file
      path: "{}"
      key: STRIPE_KEY
    inject:
      - host: api.stripe.com
        methods: [POST]
        path_prefix: /v1/charge
        header: Authorization
        prefix: "Bearer "
  - name: ANTHROPIC_API_KEY
    source:
      type: keychain
      service: taintlock-test
      account: fixture
    inject:
      - host: api.anthropic.com
        methods: [POST]
        path_prefix: /v1/
        header: x-api-key
taint:
  on_untrusted_read:
    external_write: prompt
    mcp_external_write: deny
    mcp_exec: deny
    shell_network_write: prompt
sandbox:
  workspace: "."
  deny_read: ["~/.ssh"]
  deny_write: [".git/hooks"]
audit:
  path: .taintlock/audit.jsonl
  fail_closed: true
"#,
        env_file.display()
    );
    let cfg = Config::from_yaml_str(&yaml).expect("valid config");
    let backend = HostSecretBackend::new(dir.path()).with_keychain_bin(&fake_security);
    let vault = SecretVault::load_from_config(&cfg, &backend).expect("load vault");

    assert_eq!(vault.secret_count(), 2);
    let stripe_handle = vault.handle_for("STRIPE_KEY").expect("stripe handle");
    let anthropic_handle = vault
        .handle_for("ANTHROPIC_API_KEY")
        .expect("anthropic handle");

    for h in [stripe_handle, anthropic_handle] {
        assert!(h.starts_with(HANDLE_PREFIX));
        assert_eq!(h.len(), HANDLE_LEN);
        assert!(h[HANDLE_PREFIX.len()..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    }
    assert_ne!(stripe_handle, anthropic_handle);

    // Ensure Debug never leaks real secret material.
    let debug_repr = format!("{:?}", vault);
    assert!(!debug_repr.contains(TEST_STRIPE_SECRET));
    assert!(!debug_repr.contains(TEST_KEYCHAIN_SECRET));

    // Verify keychain-loaded secret injects into allowed host/method/path/header.
    let auth = vault
        .authorize_and_rewrite_request(
            "api.anthropic.com",
            "POST",
            "/v1/messages",
            &[("x-api-key".to_string(), anthropic_handle.to_string())],
            b"{}",
        )
        .expect("authorized anthropic request");
    assert_eq!(auth.injected_secrets, vec!["ANTHROPIC_API_KEY"]);
    assert_eq!(auth.headers[0].1.as_str(), TEST_KEYCHAIN_SECRET);
}

#[test]
fn vault_enforces_strict_host_method_path_header_and_blocks_body_or_traversal() {
    let dir = tempdir().expect("tempdir");
    let env_file = dir.path().join(".env");
    fs::write(&env_file, format!("STRIPE_KEY='{}'\n", TEST_STRIPE_SECRET)).unwrap();

    let cfg = test_proxy_config(env_file.to_str().unwrap());
    let backend = HostSecretBackend::new(dir.path());
    let vault = SecretVault::load_from_config(&cfg, &backend).unwrap();
    let handle = vault.handle_for("STRIPE_KEY").unwrap().to_string();
    let auth_header = vec![("Authorization".to_string(), format!("Bearer {}", handle))];

    // Allowed exact match succeeds
    let ok = vault
        .authorize_and_rewrite_request("127.0.0.1", "POST", "/v1/charge", &auth_header, b"{}")
        .expect("allowlisted request must succeed");
    assert_eq!(ok.injected_secrets, vec!["STRIPE_KEY"]);
    assert_eq!(
        ok.headers[0].1.as_str(),
        format!("Bearer {}", TEST_STRIPE_SECRET)
    );

    // Disallowed method (DELETE) fails closed
    assert!(vault
        .authorize_and_rewrite_request("127.0.0.1", "DELETE", "/v1/charge", &auth_header, b"")
        .is_err());

    // Disallowed host fails closed
    assert!(vault
        .authorize_and_rewrite_request("evil.example", "POST", "/v1/charge", &auth_header, b"")
        .is_err());

    // Disallowed path and path traversal fail closed
    assert!(vault
        .authorize_and_rewrite_request("127.0.0.1", "POST", "/v1/charges", &auth_header, b"")
        .is_err());
    assert!(vault
        .authorize_and_rewrite_request(
            "127.0.0.1",
            "POST",
            "/v1/charge/../refund",
            &auth_header,
            b""
        )
        .is_err());
    assert!(vault
        .authorize_and_rewrite_request(
            "127.0.0.1",
            "POST",
            "/v1/charge/%2e%2e/refund",
            &auth_header,
            b""
        )
        .is_err());

    // Wrong header fails closed
    let wrong_hdr = vec![("X-Custom".to_string(), format!("Bearer {}", handle))];
    assert!(vault
        .authorize_and_rewrite_request("127.0.0.1", "POST", "/v1/charge", &wrong_hdr, b"")
        .is_err());

    // Handle in body or query fails closed
    assert!(vault
        .authorize_and_rewrite_request(
            "127.0.0.1",
            "POST",
            "/v1/charge",
            &[],
            format!("leak={}", handle).as_bytes()
        )
        .is_err());
    assert!(vault
        .authorize_and_rewrite_request(
            "127.0.0.1",
            "POST",
            &format!("/v1/charge?k={}", handle),
            &[],
            b""
        )
        .is_err());

    // Raw secret in client header fails closed
    let raw_hdr = vec![(
        "Authorization".to_string(),
        format!("Bearer {}", TEST_STRIPE_SECRET),
    )];
    assert!(vault
        .authorize_and_rewrite_request("127.0.0.1", "POST", "/v1/charge", &raw_hdr, b"")
        .is_err());
}

#[test]
fn session_ca_mints_and_caches_dns_and_ip_leaf_certs_and_writes_0600_pem() {
    let dir = tempdir().expect("tempdir");
    let ca_path = dir.path().join("session-ca.pem");
    let ca = SessionCa::generate().expect("generate session CA");
    ca.write_ca_pem_file(&ca_path).expect("write CA PEM");

    assert!(ca.ca_cert_pem().contains("BEGIN CERTIFICATE"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&ca_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let env_vars = SessionCa::child_env_vars(&ca_path);
    assert_eq!(env_vars.len(), 6);

    let c1 = ca.leaf_cert_for_host("127.0.0.1").expect("ip leaf cert");
    let c2 = ca.leaf_cert_for_host("127.0.0.1").expect("cached ip leaf");
    assert!(Arc::ptr_eq(&c1, &c2));

    let d1 = ca
        .leaf_cert_for_host("api.stripe.com")
        .expect("dns leaf cert");
    assert!(!Arc::ptr_eq(&c1, &d1));
}

// ---------------------------------------------------------------------------
// Day 2 Testable Exit Check: Live loopback HTTPS echo server + real curl
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn day2_exit_check_curl_allowlisted_post_injects_and_scrubs_raw_b64_chunk_split() {
    let dir = tempdir().expect("tempdir");
    let env_file = dir.path().join(".env");
    fs::write(&env_file, format!("STRIPE_KEY='{}'\n", TEST_STRIPE_SECRET)).unwrap();
    let audit_path = dir.path().join("audit.jsonl");

    let cfg = Arc::new(test_proxy_config(env_file.to_str().unwrap()));
    let backend = HostSecretBackend::new(dir.path());
    let vault = Arc::new(SecretVault::load_from_config(&cfg, &backend).unwrap());
    let handle = vault.handle_for("STRIPE_KEY").unwrap().to_string();

    let upstream_ca = Arc::new(SessionCa::generate().expect("upstream test CA"));
    let mock = start_mock_https_echo_server(
        Arc::clone(&upstream_ca),
        "127.0.0.1",
        TEST_STRIPE_SECRET.to_string(),
    )
    .await;

    let session_ca = Arc::new(SessionCa::generate().expect("session CA"));
    let ca_pem_path = dir.path().join("taintlock-ca.pem");
    session_ca.write_ca_pem_file(&ca_pem_path).unwrap();

    let audit = Arc::new(Mutex::new(AuditLogger::open(&audit_path).unwrap()));
    let proxy = ProxyServer::start(
        cfg,
        vault,
        Arc::clone(&session_ca),
        Some(Arc::clone(&audit)),
        ProxyOptions {
            session_id: "sess_day2_a".to_string(),
            upstream_extra_roots: vec![upstream_ca.ca_cert_der()],
            ..ProxyOptions::default()
        },
    )
    .await
    .expect("start proxy");

    let proxy_url = proxy.proxy_url();
    let target_url = format!("https://127.0.0.1:{}/v1/charge", mock.addr.port());
    let ca_pem_str = ca_pem_path.to_string_lossy().into_owned();
    let auth_arg = format!("Authorization: Bearer {}", handle);

    let output = tokio::task::spawn_blocking(move || {
        Command::new("curl")
            .env("HTTPS_PROXY", &proxy_url)
            .env("NO_PROXY", "")
            .env("no_proxy", "")
            .env("CURL_CA_BUNDLE", &ca_pem_str)
            .env("SSL_CERT_FILE", &ca_pem_str)
            .args([
                "-sS",
                "-i",
                "--http1.1",
                "-X",
                "POST",
                "-H",
                &auth_arg,
                "-d",
                "{\"amount\":100}",
                &target_url,
            ])
            .output()
            .expect("spawn curl")
    })
    .await
    .expect("join curl");

    assert!(
        output.status.success(),
        "curl failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let response_text = String::from_utf8_lossy(&output.stdout);
    assert!(
        response_text.contains("HTTP/1.1 200 OK"),
        "expected 200 OK, got:\n{}",
        response_text
    );

    // Upstream mock server MUST have received the real secret, never the handle.
    let captured = mock.captured.lock().unwrap().clone();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].method, "POST");
    assert_eq!(captured[0].path, "/v1/charge");
    assert_eq!(captured[0].body, b"{\"amount\":100}");
    let upstream_auth = captured[0]
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    assert_eq!(upstream_auth, format!("Bearer {}", TEST_STRIPE_SECRET));
    assert!(!upstream_auth.contains(&handle));

    // Client response MUST contain zero bytes of the real secret in any encoding,
    // and MUST contain [REDACTED:STRIPE_KEY] across header + raw/Base64/URL/JSON chunk splits.
    let b64_secret = STANDARD.encode(TEST_STRIPE_SECRET.as_bytes());
    let url_secret = percent_encode_upper(TEST_STRIPE_SECRET.as_bytes());
    assert!(!response_text.contains(TEST_STRIPE_SECRET));
    assert!(!response_text.contains(&b64_secret));
    assert!(!response_text.contains(&url_secret));
    assert!(response_text.contains("X-Echo-Auth: [REDACTED:STRIPE_KEY]"));
    assert!(response_text.contains("raw_split=[REDACTED:STRIPE_KEY]"));
    assert!(response_text.contains("b64_split=[REDACTED:STRIPE_KEY]"));
    assert!(response_text.contains("url=[REDACTED:STRIPE_KEY]"));
    assert!(response_text.contains("json=[REDACTED:STRIPE_KEY]"));

    proxy.shutdown().await;
    mock.shutdown().await;

    let audit_report = verify_audit_log(&audit_path).expect("audit chain must verify");
    assert!(audit_report.record_count >= 2);
    let audit_raw = fs::read_to_string(&audit_path).unwrap();
    assert!(audit_raw.contains("ASI02"));
    assert!(!audit_raw.contains(TEST_STRIPE_SECRET));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn day2_exit_check_curl_disallowed_method_and_disallowed_host_return_403_no_leak() {
    let dir = tempdir().expect("tempdir");
    let env_file = dir.path().join(".env");
    fs::write(&env_file, format!("STRIPE_KEY='{}'\n", TEST_STRIPE_SECRET)).unwrap();
    let audit_path = dir.path().join("audit.jsonl");

    let cfg = Arc::new(test_proxy_config(env_file.to_str().unwrap()));
    let backend = HostSecretBackend::new(dir.path());
    let vault = Arc::new(SecretVault::load_from_config(&cfg, &backend).unwrap());
    let handle = vault.handle_for("STRIPE_KEY").unwrap().to_string();

    let upstream_ca = Arc::new(SessionCa::generate().expect("upstream test CA"));
    let mock = start_mock_https_echo_server(
        Arc::clone(&upstream_ca),
        "127.0.0.1",
        TEST_STRIPE_SECRET.to_string(),
    )
    .await;

    let session_ca = Arc::new(SessionCa::generate().expect("session CA"));
    let ca_pem_path = dir.path().join("taintlock-ca.pem");
    session_ca.write_ca_pem_file(&ca_pem_path).unwrap();

    let audit = Arc::new(Mutex::new(AuditLogger::open(&audit_path).unwrap()));
    let proxy = ProxyServer::start(
        cfg,
        vault,
        Arc::clone(&session_ca),
        Some(Arc::clone(&audit)),
        ProxyOptions {
            session_id: "sess_day2_b".to_string(),
            upstream_extra_roots: vec![upstream_ca.ca_cert_der()],
            ..ProxyOptions::default()
        },
    )
    .await
    .expect("start proxy");

    // 1. Disallowed DELETE method on allowlisted host must return 403 and NEVER contact upstream.
    let proxy_url_1 = proxy.proxy_url();
    let delete_url = format!("https://127.0.0.1:{}/v1/charge", mock.addr.port());
    let ca_pem_1 = ca_pem_path.to_string_lossy().into_owned();
    let auth_arg_1 = format!("Authorization: Bearer {}", handle);

    let del_out = tokio::task::spawn_blocking(move || {
        Command::new("curl")
            .env("HTTPS_PROXY", &proxy_url_1)
            .env("NO_PROXY", "")
            .env("no_proxy", "")
            .env("CURL_CA_BUNDLE", &ca_pem_1)
            .args([
                "-sS",
                "-i",
                "--http1.1",
                "-X",
                "DELETE",
                "-H",
                &auth_arg_1,
                &delete_url,
            ])
            .output()
            .expect("spawn curl DELETE")
    })
    .await
    .expect("join curl DELETE");

    let del_stdout = String::from_utf8_lossy(&del_out.stdout);
    assert!(
        del_stdout.contains("HTTP/1.1 403 Forbidden"),
        "disallowed DELETE must receive 403 Forbidden, got:\n{}",
        del_stdout
    );
    assert!(!del_stdout.contains(TEST_STRIPE_SECRET));
    assert!(
        mock.captured.lock().unwrap().is_empty(),
        "upstream must NEVER receive a request on disallowed DELETE"
    );

    // 2. Disallowed host must be rejected at CONNECT with 403 Forbidden.
    let proxy_url_2 = proxy.proxy_url();
    let ca_pem_2 = ca_pem_path.to_string_lossy().into_owned();
    let auth_arg_2 = format!("Authorization: Bearer {}", handle);

    let host_out = tokio::task::spawn_blocking(move || {
        Command::new("curl")
            .env("HTTPS_PROXY", &proxy_url_2)
            .env("NO_PROXY", "")
            .env("no_proxy", "")
            .env("CURL_CA_BUNDLE", &ca_pem_2)
            .args([
                "-sS",
                "-v",
                "--http1.1",
                "-X",
                "POST",
                "-H",
                &auth_arg_2,
                "https://disallowed.invalid/steal",
            ])
            .output()
            .expect("spawn curl disallowed host")
    })
    .await
    .expect("join curl disallowed host");

    assert!(
        !host_out.status.success(),
        "disallowed host must fail curl with non-zero exit"
    );
    let host_stderr = String::from_utf8_lossy(&host_out.stderr);
    assert!(
        host_stderr.contains("403"),
        "expected HTTP 403 CONNECT denial in curl stderr, got:\n{}",
        host_stderr
    );
    assert!(!host_stderr.contains(TEST_STRIPE_SECRET));

    proxy.shutdown().await;
    mock.shutdown().await;

    let audit_report = verify_audit_log(&audit_path).expect("audit chain must verify");
    assert!(audit_report.record_count >= 2);
    let audit_raw = fs::read_to_string(&audit_path).unwrap();
    assert!(audit_raw.contains("secret_injection_denied"));
    assert!(audit_raw.contains("egress_denied"));
    assert!(!audit_raw.contains(TEST_STRIPE_SECRET));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn day2_curl_tunnel_host_passes_opaque_tls_without_mitm() {
    let dir = tempdir().expect("tempdir");
    let env_file = dir.path().join(".env");
    fs::write(&env_file, format!("STRIPE_KEY='{}'\n", TEST_STRIPE_SECRET)).unwrap();

    let cfg = Arc::new(test_proxy_config(env_file.to_str().unwrap()));
    let backend = HostSecretBackend::new(dir.path());
    let vault = Arc::new(SecretVault::load_from_config(&cfg, &backend).unwrap());

    // Mock server serves a cert for "localhost" signed by upstream_ca (NOT session_ca).
    let upstream_ca = Arc::new(SessionCa::generate().expect("upstream CA"));
    let upstream_ca_pem = dir.path().join("upstream-ca.pem");
    upstream_ca.write_ca_pem_file(&upstream_ca_pem).unwrap();

    let mock = start_mock_https_echo_server(
        Arc::clone(&upstream_ca),
        "localhost",
        TEST_STRIPE_SECRET.to_string(),
    )
    .await;

    let session_ca = Arc::new(SessionCa::generate().expect("session CA"));
    let proxy = ProxyServer::start(
        cfg,
        vault,
        session_ca,
        None,
        ProxyOptions {
            session_id: "sess_day2_tunnel".to_string(),
            ..ProxyOptions::default()
        },
    )
    .await
    .expect("start proxy");

    // Client trusts ONLY upstream_ca. If the proxy attempted MITM with session_ca,
    // TLS verification would fail; succeeding proves opaque tunnel_hosts passthrough.
    let proxy_url = proxy.proxy_url();
    let target_url = format!("https://localhost:{}/ping", mock.addr.port());
    let ca_str = upstream_ca_pem.to_string_lossy().into_owned();

    let out = tokio::task::spawn_blocking(move || {
        Command::new("curl")
            .env("HTTPS_PROXY", &proxy_url)
            .env("NO_PROXY", "")
            .env("no_proxy", "")
            .env("CURL_CA_BUNDLE", &ca_str)
            .args(["-sS", "--http1.1", &target_url])
            .output()
            .expect("spawn curl tunnel")
    })
    .await
    .expect("join curl tunnel");

    assert!(
        out.status.success(),
        "opaque tunnel curl failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "pong-opaque-tunnel");

    proxy.shutdown().await;
    mock.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn day2_curl_streaming_sse_passes_through_and_scrubs_secrets() {
    let dir = tempdir().expect("tempdir");
    let env_file = dir.path().join(".env");
    fs::write(&env_file, format!("STRIPE_KEY='{}'\n", TEST_STRIPE_SECRET)).unwrap();

    let cfg = Arc::new(test_proxy_config(env_file.to_str().unwrap()));
    let backend = HostSecretBackend::new(dir.path());
    let vault = Arc::new(SecretVault::load_from_config(&cfg, &backend).unwrap());

    let upstream_ca = Arc::new(SessionCa::generate().expect("upstream CA"));
    let mock = start_mock_https_echo_server(
        Arc::clone(&upstream_ca),
        "127.0.0.1",
        TEST_STRIPE_SECRET.to_string(),
    )
    .await;

    let session_ca = Arc::new(SessionCa::generate().expect("session CA"));
    let ca_pem_path = dir.path().join("session-ca.pem");
    session_ca.write_ca_pem_file(&ca_pem_path).unwrap();

    let proxy = ProxyServer::start(
        cfg,
        vault,
        session_ca,
        None,
        ProxyOptions {
            session_id: "sess_day2_sse".to_string(),
            upstream_extra_roots: vec![upstream_ca.ca_cert_der()],
            ..ProxyOptions::default()
        },
    )
    .await
    .expect("start proxy");

    let proxy_url = proxy.proxy_url();
    let sse_url = format!("https://127.0.0.1:{}/v1/sse", mock.addr.port());
    let ca_str = ca_pem_path.to_string_lossy().into_owned();

    let out = tokio::task::spawn_blocking(move || {
        Command::new("curl")
            .env("HTTPS_PROXY", &proxy_url)
            .env("NO_PROXY", "")
            .env("no_proxy", "")
            .env("CURL_CA_BUNDLE", &ca_str)
            .args(["-sS", "-N", "--http1.1", &sse_url])
            .output()
            .expect("spawn curl sse")
    })
    .await
    .expect("join curl sse");

    assert!(
        out.status.success(),
        "SSE curl failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body = String::from_utf8_lossy(&out.stdout);
    assert!(body.contains("data: event-one\n\n"));
    assert!(body.contains("data: leaked=[REDACTED:STRIPE_KEY] end\n\n"));
    assert!(body.contains("data: event-three\n\n"));
    assert!(!body.contains(TEST_STRIPE_SECRET));

    proxy.shutdown().await;
    mock.shutdown().await;
}
