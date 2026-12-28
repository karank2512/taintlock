use std::collections::BTreeSet;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, ServerName};
use serde_json::json;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zeroize::Zeroizing;

use crate::audit::{AuditDecision, AuditEvent, AuditLogger, AuditSurface, OwaspTag};
use crate::ca::SessionCa;
use crate::config::Config;
use crate::error::{Result, TaintLockError};
use crate::lockfile::sha256_hex;
use crate::provenance::{new_ref, PROVENANCE_SCHEMA, SOURCE_READ_EVENT, SOURCE_SUPPLIED_EVENT};
use crate::scrubber::{ScrubRuleSet, SlidingWindowScrubber};
use crate::taint::{
    ApprovalGate, GateClosure, NonInteractiveDenyGate, SinkAction, SinkEnforcementOutcome,
    SinkKind, TaintEngine,
};
use crate::vault::SecretVault;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_HEADER_COUNT: usize = 128;
const MAX_INTERIM_RESPONSES: usize = 8;
const DEFAULT_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const STREAM_READ_BUF_SIZE: usize = 8 * 1024;

/// Configuration options for starting the local selective TLS proxy.
pub struct ProxyOptions {
    pub session_id: String,
    /// Optional additional upstream CA certificates (used for local loopback HTTPS test servers).
    pub upstream_extra_roots: Vec<CertificateDer<'static>>,
    pub max_request_body_bytes: usize,
    /// Optional shared session taint engine enabling cross-surface IFC enforcement.
    pub taint: Option<Arc<TaintEngine>>,
    /// Out-of-band approval gate invoked when a tainted sink policy is `prompt`.
    pub approval_gate: Arc<dyn ApprovalGate>,
}

impl fmt::Debug for ProxyOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyOptions")
            .field("session_id", &self.session_id)
            .field("upstream_extra_roots", &self.upstream_extra_roots.len())
            .field("max_request_body_bytes", &self.max_request_body_bytes)
            .field("taint_enabled", &self.taint.is_some())
            .finish()
    }
}

impl Default for ProxyOptions {
    fn default() -> Self {
        Self {
            session_id: "session".to_string(),
            upstream_extra_roots: Vec::new(),
            max_request_body_bytes: DEFAULT_MAX_BODY_BYTES,
            taint: None,
            approval_gate: Arc::new(NonInteractiveDenyGate),
        }
    }
}

/// Running local proxy handle listening on `127.0.0.1:<ephemeral>`.
pub struct ProxyHandle {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl ProxyHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn proxy_url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    /// Gracefully stop accepting new connections and await the listener task.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

struct ProxyState {
    intercept_hosts: BTreeSet<String>,
    tunnel_hosts: BTreeSet<String>,
    vault: Arc<SecretVault>,
    ca: Arc<SessionCa>,
    audit: Option<Arc<Mutex<AuditLogger>>>,
    taint: Option<Arc<TaintEngine>>,
    approval_gate: Arc<dyn ApprovalGate>,
    tls_connector: TlsConnector,
    session_id: String,
    max_request_body_bytes: usize,
}

impl ProxyState {
    fn record_audit(
        &self,
        event_type: &str,
        owasp_tag: OwaspTag,
        decision: AuditDecision,
        details: serde_json::Value,
    ) -> Result<()> {
        let Some(audit) = &self.audit else {
            return Ok(());
        };
        let written = crate::audit::append_shared(
            audit,
            AuditEvent {
                session_id: self.session_id.clone(),
                surface: AuditSurface::Http,
                event_type: event_type.to_string(),
                owasp_tag,
                decision,
                details,
                timestamp: None,
            },
        );
        // Later decisions could no longer be explained, on this surface or any other.
        if let (Err(_), Some(taint)) = (&written, &self.taint) {
            taint.close_gates(GateClosure::AuditFailed);
        }
        written
    }
}

/// Selective local HTTP/HTTPS proxy supporting `intercept_hosts` (TLS MITM with
/// handle substitution and streaming byte-scrubbing) and `tunnel_hosts` (opaque CONNECT).
pub struct ProxyServer;

impl ProxyServer {
    pub async fn start(
        config: Arc<Config>,
        vault: Arc<SecretVault>,
        ca: Arc<SessionCa>,
        audit: Option<Arc<Mutex<AuditLogger>>>,
        options: ProxyOptions,
    ) -> Result<ProxyHandle> {
        let client_tls = build_upstream_tls_config(&options.upstream_extra_roots)?;
        let state = Arc::new(ProxyState {
            intercept_hosts: config.egress.intercept_hosts.iter().cloned().collect(),
            tunnel_hosts: config.egress.tunnel_hosts.iter().cloned().collect(),
            vault,
            ca,
            audit,
            taint: options.taint,
            approval_gate: options.approval_gate,
            tls_connector: TlsConnector::from(client_tls),
            session_id: options.session_id,
            max_request_body_bytes: options.max_request_body_bytes,
        });

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(TaintLockError::io_no_path)?;
        let local_addr = listener.local_addr().map_err(TaintLockError::io_no_path)?;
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
                        match accepted {
                            Ok((stream, _peer)) => {
                                let conn_state = Arc::clone(&state);
                                tokio::spawn(async move {
                                    let _ = handle_client_connection(stream, conn_state).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(ProxyHandle {
            local_addr,
            shutdown_tx,
            task,
        })
    }
}

fn build_upstream_tls_config(
    extra_roots: &[CertificateDer<'static>],
) -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for cert in extra_roots {
        roots.add(cert.clone()).map_err(|err| {
            TaintLockError::Proxy(format!("invalid upstream root CA certificate: {}", err))
        })?;
    }

    let provider = crate::ca::tls_crypto_provider();
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| TaintLockError::Proxy(format!("upstream TLS setup failed: {}", err)))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

pub(crate) struct HttpRequestHead {
    pub(crate) method: String,
    pub(crate) target: String,
    headers: Vec<(String, String)>,
}

struct HttpResponseHead {
    status_code: u16,
    reason: String,
    headers: Vec<(String, String)>,
}

async fn handle_client_connection(stream: TcpStream, state: Arc<ProxyState>) -> Result<()> {
    let mut reader = BufReader::new(stream);
    let Some(req) = read_http_request_head(&mut reader).await? else {
        return Ok(());
    };

    // Nothing leaves while required hooks have not reported, or after a session was invalidated.
    // A tunnel that is already open is not cut here; the supervisor stops its process group.
    if let Some(closure) = state.taint.as_ref().and_then(|t| t.gate_closure()) {
        state.record_audit(
            "egress_denied",
            OwaspTag::Asi01,
            AuditDecision::Deny,
            json!({"method": req.method, "reason": closure.as_str()}),
        )?;
        return write_error_response(
            &mut reader.into_inner(),
            403,
            "Forbidden",
            &format!("taintlock: {}", closure.as_str()),
        )
        .await;
    }

    if req.method == "CONNECT" {
        handle_connect(reader, &req.target, state).await
    } else {
        handle_plain_http(reader, req, state).await
    }
}

async fn handle_connect(
    reader: BufReader<TcpStream>,
    authority: &str,
    state: Arc<ProxyState>,
) -> Result<()> {
    let buffered_extra = !reader.buffer().is_empty();
    let mut client = reader.into_inner();
    if buffered_extra {
        write_error_response(&mut client, 400, "Bad Request", "unexpected pipelined data").await?;
        return Ok(());
    }

    let Some((host, port)) = parse_authority(authority, 443) else {
        write_error_response(&mut client, 400, "Bad Request", "invalid CONNECT authority").await?;
        return Ok(());
    };

    if state.intercept_hosts.contains(&host) {
        state.record_audit(
            "https_intercept_connect",
            OwaspTag::None,
            AuditDecision::Allow,
            json!({"host": host, "port": port}),
        )?;
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(TaintLockError::io_no_path)?;
        client.flush().await.map_err(TaintLockError::io_no_path)?;

        let server_cfg = state.ca.server_config_for_host(&host)?;
        let acceptor = TlsAcceptor::from(server_cfg);
        let tls_stream = acceptor
            .accept(client)
            .await
            .map_err(|err| TaintLockError::Proxy(format!("MITM TLS handshake failed: {}", err)))?;
        handle_intercepted_https(tls_stream, &host, port, state).await
    } else if state.tunnel_hosts.contains(&host) {
        state.record_audit(
            "https_tunnel_connect",
            OwaspTag::None,
            AuditDecision::Allow,
            json!({"host": host, "port": port}),
        )?;
        let mut upstream = match TcpStream::connect((host.as_str(), port)).await {
            Ok(conn) => conn,
            Err(_) => {
                write_error_response(&mut client, 502, "Bad Gateway", "upstream connect failed")
                    .await?;
                return Ok(());
            }
        };
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(TaintLockError::io_no_path)?;
        client.flush().await.map_err(TaintLockError::io_no_path)?;
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        Ok(())
    } else {
        state.record_audit(
            "egress_denied",
            OwaspTag::Asi01,
            AuditDecision::Deny,
            json!({"host": host, "port": port, "method": "CONNECT"}),
        )?;
        write_error_response(
            &mut client,
            403,
            "Forbidden",
            "taintlock: egress host is not allowlisted",
        )
        .await
    }
}

async fn handle_intercepted_https(
    tls_stream: tokio_rustls::server::TlsStream<TcpStream>,
    host: &str,
    port: u16,
    state: Arc<ProxyState>,
) -> Result<()> {
    let mut client_reader = BufReader::new(tls_stream);
    let Some(req) = read_http_request_head(&mut client_reader).await? else {
        return Ok(());
    };
    if let Some(upgrade_proto) = requested_upgrade_protocol(&req.headers) {
        let mut client_stream = client_reader.into_inner();
        state.record_audit(
            "http_upgrade_denied",
            OwaspTag::None,
            AuditDecision::Deny,
            json!({"host": host, "method": req.method, "upgrade": upgrade_proto}),
        )?;
        write_error_response(
            &mut client_stream,
            501,
            "Not Implemented",
            "taintlock: protocol upgrade (such as WebSocket) is not supported on intercepted hosts; move host to tunnel_hosts for opaque tunneling",
        )
        .await?;
        return Ok(());
    }
    let req_body = match read_http_body(
        &mut client_reader,
        &req.headers,
        state.max_request_body_bytes,
    )
    .await
    {
        Ok(b) => b,
        Err(TaintLockError::Proxy(msg)) if msg.contains("maximum allowed size") => {
            let mut client_stream = client_reader.into_inner();
            state.record_audit(
                "http_body_too_large",
                OwaspTag::None,
                AuditDecision::Deny,
                json!({"host": host, "method": req.method, "reason": msg}),
            )?;
            write_error_response(
                &mut client_stream,
                413,
                "Payload Too Large",
                "taintlock: request body exceeded configured size limit",
            )
            .await?;
            return Ok(());
        }
        Err(err) => return Err(err),
    };
    let mut client_stream = client_reader.into_inner();

    let authorized = match state.vault.authorize_and_rewrite_request(
        host,
        &req.method,
        &req.target,
        &req.headers,
        &req_body,
    ) {
        Ok(auth) => auth,
        Err(denied) => {
            state.record_audit(
                "secret_injection_denied",
                OwaspTag::Asi02,
                AuditDecision::Deny,
                json!({
                    "host": host,
                    "method": req.method,
                    "path": req.target.split('?').next().unwrap_or(&req.target),
                    "secret": denied.secret_name,
                    "reason": denied.reason
                }),
            )?;
            write_error_response(
                &mut client_stream,
                403,
                "Forbidden",
                &format!("taintlock: {}", denied.reason),
            )
            .await?;
            return Ok(());
        }
    };

    let request_ref = new_ref("req")?;
    if let Some(deny_reason) = enforce_http_taint_gate(
        &state,
        &request_ref,
        "https",
        host,
        &req.method,
        &req.target,
        &req_body,
    )
    .await?
    {
        write_error_response(
            &mut client_stream,
            403,
            "Forbidden",
            &format!("taintlock: {}", deny_reason),
        )
        .await?;
        return Ok(());
    }

    state.record_audit(
        "http_request_authorized",
        OwaspTag::None,
        AuditDecision::Allow,
        json!({
            "scheme": "https",
            "host": host,
            "method": req.method,
            "path": req.target.split('?').next().unwrap_or_default(),
            "injected_secrets": authorized.injected_secrets,
            "request_ref": request_ref
        }),
    )?;
    let upstream_tcp = match TcpStream::connect((host, port)).await {
        Ok(conn) => conn,
        Err(_) => {
            write_error_response(
                &mut client_stream,
                502,
                "Bad Gateway",
                "taintlock: failed to connect to upstream host",
            )
            .await?;
            return Ok(());
        }
    };

    let server_name = ServerName::try_from(host.to_string()).map_err(|_| {
        TaintLockError::Proxy(format!("invalid TLS ServerName for upstream '{}'", host))
    })?;
    let mut upstream_tls = match state.tls_connector.connect(server_name, upstream_tcp).await {
        Ok(conn) => conn,
        Err(_) => {
            write_error_response(
                &mut client_stream,
                502,
                "Bad Gateway",
                "taintlock: upstream TLS handshake failed",
            )
            .await?;
            return Ok(());
        }
    };

    send_upstream_request(
        &mut upstream_tls,
        host,
        port,
        &req.method,
        &req.target,
        &authorized.headers,
        &req_body,
    )
    .await?;

    let relayed = relay_and_scrub_response(
        upstream_tls,
        &mut client_stream,
        &req.method,
        state.vault.scrub_rules(),
        Some((&state, host, &request_ref)),
        || {
            record_http_taint_effects(
                &state,
                &request_ref,
                "https",
                host,
                &req.method,
                &req.target,
                !authorized.injected_secrets.is_empty(),
            )
        },
    )
    .await;
    record_http_delivery(&state, &request_ref, host, &req.method, relayed)
}

async fn handle_plain_http(
    mut reader: BufReader<TcpStream>,
    req: HttpRequestHead,
    state: Arc<ProxyState>,
) -> Result<()> {
    if let Some(upgrade_proto) = requested_upgrade_protocol(&req.headers) {
        let mut client = reader.into_inner();
        state.record_audit(
            "http_upgrade_denied",
            OwaspTag::None,
            AuditDecision::Deny,
            json!({"target": req.target, "method": req.method, "upgrade": upgrade_proto}),
        )?;
        write_error_response(
            &mut client,
            501,
            "Not Implemented",
            "taintlock: protocol upgrade (such as WebSocket) is not supported on intercepted hosts; move host to tunnel_hosts for opaque tunneling",
        )
        .await?;
        return Ok(());
    }
    let body = match read_http_body(&mut reader, &req.headers, state.max_request_body_bytes).await {
        Ok(b) => b,
        Err(TaintLockError::Proxy(msg)) if msg.contains("maximum allowed size") => {
            let mut client = reader.into_inner();
            write_error_response(
                &mut client,
                413,
                "Payload Too Large",
                "taintlock: request body exceeded configured size limit",
            )
            .await?;
            return Ok(());
        }
        Err(err) => return Err(err),
    };
    let mut client = reader.into_inner();

    let Some((host, port, origin_target)) = parse_http_proxy_url(&req.target) else {
        write_error_response(
            &mut client,
            400,
            "Bad Request",
            "taintlock: expected absolute http:// proxy target",
        )
        .await?;
        return Ok(());
    };

    if !state.intercept_hosts.contains(&host) {
        state.record_audit(
            "egress_denied",
            OwaspTag::Asi01,
            AuditDecision::Deny,
            json!({"host": host, "port": port, "method": req.method, "scheme": "http"}),
        )?;
        write_error_response(
            &mut client,
            403,
            "Forbidden",
            "taintlock: egress host is not allowlisted",
        )
        .await?;
        return Ok(());
    }

    // Plaintext HTTP must never transmit secrets or handles.
    let auth = match state.vault.authorize_and_rewrite_request(
        &host,
        &req.method,
        &origin_target,
        &req.headers,
        &body,
    ) {
        Ok(auth) if !auth.injected_secrets.is_empty() => {
            state.record_audit(
                "plaintext_secret_denied",
                OwaspTag::Asi02,
                AuditDecision::Deny,
                json!({"host": host, "method": req.method, "reason": "secret injection requires HTTPS"}),
            )?;
            write_error_response(
                &mut client,
                403,
                "Forbidden",
                "taintlock: secret injection is forbidden over plaintext HTTP",
            )
            .await?;
            return Ok(());
        }
        Ok(auth) => auth,
        Err(denied) => {
            state.record_audit(
                "secret_injection_denied",
                OwaspTag::Asi02,
                AuditDecision::Deny,
                json!({"host": host, "method": req.method, "reason": denied.reason}),
            )?;
            write_error_response(
                &mut client,
                403,
                "Forbidden",
                &format!("taintlock: {}", denied.reason),
            )
            .await?;
            return Ok(());
        }
    };

    let request_ref = new_ref("req")?;
    if let Some(deny_reason) = enforce_http_taint_gate(
        &state,
        &request_ref,
        "http",
        &host,
        &req.method,
        &origin_target,
        &body,
    )
    .await?
    {
        write_error_response(
            &mut client,
            403,
            "Forbidden",
            &format!("taintlock: {}", deny_reason),
        )
        .await?;
        return Ok(());
    }

    state.record_audit(
        "http_request_authorized",
        OwaspTag::None,
        AuditDecision::Allow,
        json!({
            "scheme": "http",
            "host": host,
            "method": req.method,
            "path": origin_target.split('?').next().unwrap_or_default(),
            "injected_secrets": auth.injected_secrets,
            "request_ref": request_ref
        }),
    )?;
    let mut upstream = match TcpStream::connect((host.as_str(), port)).await {
        Ok(conn) => conn,
        Err(_) => {
            write_error_response(
                &mut client,
                502,
                "Bad Gateway",
                "taintlock: upstream connect failed",
            )
            .await?;
            return Ok(());
        }
    };

    send_upstream_request(
        &mut upstream,
        &host,
        port,
        &req.method,
        &origin_target,
        &auth.headers,
        &body,
    )
    .await?;

    let relayed = relay_and_scrub_response(
        upstream,
        &mut client,
        &req.method,
        state.vault.scrub_rules(),
        Some((&state, &host, &request_ref)),
        || {
            record_http_taint_effects(
                &state,
                &request_ref,
                "http",
                &host,
                &req.method,
                &origin_target,
                false,
            )
        },
    )
    .await;
    record_http_delivery(&state, &request_ref, &host, &req.method, relayed)
}

fn is_mutating_http_method(method: &str) -> bool {
    matches!(method, "POST" | "PUT" | "PATCH" | "DELETE")
}

fn requested_upgrade_protocol(headers: &[(String, String)]) -> Option<String> {
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("upgrade") && !v.trim().is_empty() {
            return Some(v.trim().to_ascii_lowercase());
        }
    }
    None
}

async fn enforce_http_taint_gate(
    state: &Arc<ProxyState>,
    request_ref: &str,
    scheme: &str,
    host: &str,
    method: &str,
    target: &str,
    body: &[u8],
) -> Result<Option<String>> {
    let Some(taint) = state.taint.as_ref() else {
        return Ok(None);
    };
    if !is_mutating_http_method(method) {
        return Ok(None);
    }

    let path_only = target.split('?').next().unwrap_or(target);
    let action = SinkAction {
        surface: AuditSurface::Http,
        kind: SinkKind::ExternalHttpWrite,
        target: host.to_string(),
        method: method.to_string(),
        path: path_only.to_string(),
        summary: format!(
            "{} {}://{}{} ({} bytes)",
            method,
            scheme,
            host,
            path_only,
            body.len()
        ),
        payload_sha256: Some(sha256_hex(body)),
    };

    let taint_clone = Arc::clone(taint);
    let gate_clone = Arc::clone(&state.approval_gate);
    let outcome = tokio::task::spawn_blocking(move || {
        taint_clone.enforce_sink_recorded(&action, gate_clone.as_ref())
    })
    .await;
    let Ok((record, outcome)) = outcome else {
        return Ok(Some("internal approval gate failure".to_string()));
    };

    Ok(match outcome {
        SinkEnforcementOutcome::Allowed {
            via_approval,
            cleared_taint,
            action_sha256,
        } => {
            if cleared_taint {
                state.record_audit(
                    "taint_cleared_by_human",
                    OwaspTag::None,
                    AuditDecision::Allow,
                    json!({
                        "host": host,
                        "method": method,
                        "path": path_only,
                        "action_sha256": action_sha256,
                        "request_ref": request_ref,
                        "taint_state_seq": record.cleared_state_seq
                    }),
                )?;
            }
            state.record_audit(
                if via_approval {
                    "taint_sink_approved_once"
                } else {
                    "taint_sink_allowed"
                },
                OwaspTag::None,
                AuditDecision::Allow,
                record.annotate(json!({
                    "host": host,
                    "method": method,
                    "path": path_only,
                    "action_sha256": action_sha256,
                    "request_ref": request_ref
                })),
            )?;
            None
        }
        // The HTTP proxy cannot persist a pending record, so a hold fails closed as a denial.
        SinkEnforcementOutcome::Denied {
            action_sha256,
            reason,
        }
        | SinkEnforcementOutcome::Held {
            action_sha256,
            reason,
        } => {
            state.record_audit(
                "taint_sink_denied",
                OwaspTag::Asi01,
                AuditDecision::Deny,
                record.annotate(json!({
                    "host": host,
                    "method": method,
                    "path": path_only,
                    "action_sha256": action_sha256,
                    "reason": reason,
                    "request_ref": request_ref
                })),
            )?;
            Some(reason)
        }
    })
}

fn record_http_taint_effects(
    state: &Arc<ProxyState>,
    request_ref: &str,
    scheme: &str,
    host: &str,
    method: &str,
    target: &str,
    used_vaulted_secret: bool,
) -> Result<()> {
    let Some(taint) = state.taint.as_ref() else {
        return Ok(());
    };
    let (classification, basis, policy_rule) = if taint.is_llm_host(host) {
        ("trusted", "host_allowlist", "egress.llm_hosts")
    } else if taint.is_trusted_read_host(host) {
        ("trusted", "host_allowlist", "taint.trusted_read_hosts")
    } else {
        ("untrusted", "host_default", "taint.trusted_read_hosts")
    };
    // Host, method and rule only: paths and query strings can carry private values.
    state.record_audit(
        SOURCE_READ_EVENT,
        OwaspTag::None,
        AuditDecision::Info,
        json!({
            "schema": PROVENANCE_SCHEMA,
            "event_ref": new_ref("read")?,
            "request_ref": request_ref,
            "stage": "response_head_observed",
            "channel": "http",
            "host": host,
            "tool_or_method": method,
            "source_identity": host,
            "classification": classification,
            "classification_scope": "host",
            "basis": basis,
            "policy_rule": policy_rule,
            // Only GET responses raise UNTRUSTED_READ; other methods are recorded, not tainting.
            "raised_state": method == "GET" && classification == "untrusted"
        }),
    )?;
    mark_http_reads(
        taint,
        scheme,
        host,
        method,
        target,
        used_vaulted_secret,
        |event, mut details| {
            details["request_ref"] = json!(request_ref);
            state.record_audit(event, OwaspTag::None, AuditDecision::Info, details)
        },
    )
}

/// Record whether the whole response was written to the client socket. A failed relay may have
/// delivered part of it, so that is recorded too, without masking the relay error.
fn record_http_delivery(
    state: &ProxyState,
    request_ref: &str,
    host: &str,
    method: &str,
    relayed: Result<(u16, Vec<String>)>,
) -> Result<()> {
    let audited = state.record_audit(
        SOURCE_SUPPLIED_EVENT,
        OwaspTag::None,
        AuditDecision::Info,
        json!({
            "schema": PROVENANCE_SCHEMA,
            "request_ref": request_ref,
            "stage": if relayed.is_ok() { "supplied_to_client" } else { "supply_incomplete" },
            "channel": "http",
            "source_identity": host,
            "tool_or_method": method
        }),
    );
    relayed?;
    audited
}

fn mark_http_reads(
    taint: &TaintEngine,
    scheme: &str,
    host: &str,
    method: &str,
    target: &str,
    used_vaulted_secret: bool,
    audit: impl Fn(&str, serde_json::Value) -> Result<()>,
) -> Result<()> {
    let path_only = target.split('?').next().unwrap_or(target);

    if method == "GET" && !taint.is_trusted_read_host(host) {
        let source = format!("GET {}://{}{}", scheme, host, path_only);
        let state_seq = taint.mark_untrusted_read(AuditSurface::Http, source.clone());
        audit(
            "taint_marked_untrusted",
            json!({
                "host": host,
                "method": method,
                "path": path_only,
                "source": source,
                "taint_state_seq": state_seq
            }),
        )?;
    }

    if used_vaulted_secret && !taint.is_llm_host(host) {
        let source = format!("{} {}://{}{}", method, scheme, host, path_only);
        let state_seq = taint.mark_sensitive_read(AuditSurface::Http, source.clone());
        audit(
            "taint_marked_sensitive",
            json!({
                "host": host,
                "method": method,
                "path": path_only,
                "source": source,
                "taint_state_seq": state_seq
            }),
        )?;
    }
    Ok(())
}

async fn send_upstream_request<W: AsyncWrite + Unpin>(
    upstream: &mut W,
    host: &str,
    port: u16,
    method: &str,
    target: &str,
    headers: &[(String, Zeroizing<String>)],
    body: &[u8],
) -> Result<()> {
    let mut wire = Zeroizing::new(Vec::with_capacity(512 + body.len()));
    wire.extend_from_slice(format!("{} {} HTTP/1.1\r\n", method, target).as_bytes());

    let mut has_host = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("proxy-connection")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("keep-alive")
            || name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("accept-encoding")
        {
            continue;
        }
        if name.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        wire.extend_from_slice(name.as_bytes());
        wire.extend_from_slice(b": ");
        wire.extend_from_slice(value.as_bytes());
        wire.extend_from_slice(b"\r\n");
    }

    if !has_host {
        let host_hdr = if port == 443 || port == 80 {
            host.to_string()
        } else {
            format!("{}:{}", host, port)
        };
        wire.extend_from_slice(format!("Host: {}\r\n", host_hdr).as_bytes());
    }

    // Request identity encoding so the sliding-window scrubber inspects uncompressed payloads.
    wire.extend_from_slice(b"Accept-Encoding: identity\r\n");
    wire.extend_from_slice(b"Connection: close\r\n");
    if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        wire.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(body);

    upstream
        .write_all(&wire)
        .await
        .map_err(TaintLockError::io_no_path)?;
    upstream.flush().await.map_err(TaintLockError::io_no_path)?;
    // `wire` drops here and zeroizes secret header bytes in RAM.
    Ok(())
}

fn is_interim_hop_header(name: &str, headers: &[(String, String)]) -> bool {
    ["proxy-connection", "te", "trailer", "upgrade"]
        .iter()
        .any(|field| name.eq_ignore_ascii_case(field))
        || headers.iter().any(|(key, value)| {
            key.eq_ignore_ascii_case("connection")
                && value
                    .split(',')
                    .any(|field| name.eq_ignore_ascii_case(field.trim()))
        })
}

async fn write_response_head<W: AsyncWrite + Unpin>(
    client: &mut W,
    resp: &HttpResponseHead,
    no_body: bool,
    rules: &Arc<ScrubRuleSet>,
    redacted_secrets: &mut ResponseAudit<'_>,
) -> Result<(bool, Option<u64>)> {
    let interim = resp.status_code < 200;
    let mut head_bytes = Vec::with_capacity(512);
    head_bytes
        .extend_from_slice(format!("HTTP/1.1 {} {}\r\n", resp.status_code, resp.reason).as_bytes());

    let mut is_chunked = false;
    let mut content_length: Option<u64> = None;

    for (name, val) in &resp.headers {
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
            continue;
        }
        if name.eq_ignore_ascii_case("content-length") {
            content_length = val.trim().parse::<u64>().ok();
            continue;
        }
        if name.eq_ignore_ascii_case("connection") || name.eq_ignore_ascii_case("keep-alive") {
            continue;
        }

        if interim && is_interim_hop_header(name, &resp.headers) {
            continue;
        }

        let (scrubbed_val, hits) = rules.scrub_str(val);
        redacted_secrets.record(hits)?;
        head_bytes.extend_from_slice(name.as_bytes());
        head_bytes.extend_from_slice(b": ");
        head_bytes.extend_from_slice(scrubbed_val.as_bytes());
        head_bytes.extend_from_slice(b"\r\n");
    }

    if !interim {
        head_bytes.extend_from_slice(b"Connection: close\r\n");
    }
    if !no_body {
        head_bytes.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
    }
    head_bytes.extend_from_slice(b"\r\n");

    client
        .write_all(&head_bytes)
        .await
        .map_err(TaintLockError::io_no_path)?;
    client.flush().await.map_err(TaintLockError::io_no_path)?;

    Ok((is_chunked, content_length))
}

async fn relay_and_scrub_response<R, W>(
    upstream: R,
    client: &mut W,
    request_method: &str,
    rules: Arc<ScrubRuleSet>,
    // State, host and request reference; `None` only in unit tests.
    audit: Option<(&ProxyState, &str, &str)>,
    before_forward: impl FnOnce() -> Result<()>,
) -> Result<(u16, Vec<String>)>
where
    R: tokio::io::AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut upstream_reader = BufReader::new(upstream);
    let mut redacted_secrets = ResponseAudit {
        audit,
        names: Vec::new(),
    };
    let mut interim_count = 0;
    let mut before_forward = Some(before_forward);
    let (status_code, is_chunked, content_length) = loop {
        let resp = read_http_response_head(&mut upstream_reader).await?;
        let status = resp.status_code;
        if status == 101 {
            return Err(TaintLockError::Proxy(
                "upstream protocol switch forbidden".to_string(),
            ));
        }
        if status < 100 {
            return Err(TaintLockError::Proxy("invalid upstream status".to_string()));
        }
        if status < 200 {
            if interim_count == MAX_INTERIM_RESPONSES {
                return Err(TaintLockError::Proxy(
                    "too many interim responses".to_string(),
                ));
            }
            interim_count += 1;
        }

        // A head alone can expose data, even if a later read or write fails.
        if let Some(mark_reads) = before_forward.take() {
            mark_reads()?;
        }
        if let Some((state, host, request_ref)) = audit {
            state.record_audit(
                "http_response_head",
                OwaspTag::None,
                AuditDecision::Allow,
                json!({"host":host,"method":request_method,"status":status,"request_ref":request_ref}),
            )?;
        }
        let no_body = status < 200 || request_method == "HEAD" || matches!(status, 204 | 304);
        let (chunked, length) =
            write_response_head(client, &resp, no_body, &rules, &mut redacted_secrets).await?;
        if status < 200 {
            continue;
        }
        if no_body {
            return Ok((status, redacted_secrets.names));
        }
        break (status, chunked, length);
    };

    let mut scrubber = SlidingWindowScrubber::new(rules);

    if is_chunked {
        stream_chunked_response(
            &mut upstream_reader,
            client,
            &mut scrubber,
            &mut redacted_secrets,
        )
        .await?;
    } else if let Some(len) = content_length {
        stream_fixed_length_response(
            &mut upstream_reader,
            len,
            client,
            &mut scrubber,
            &mut redacted_secrets,
        )
        .await?;
    } else {
        stream_eof_response(
            &mut upstream_reader,
            client,
            &mut scrubber,
            &mut redacted_secrets,
        )
        .await?;
    }

    let final_out = scrubber.finish();
    redacted_secrets.record(final_out.redacted_secrets)?;
    if !final_out.bytes.is_empty() {
        write_http_chunk(client, &final_out.bytes).await?;
    }
    client
        .write_all(b"0\r\n\r\n")
        .await
        .map_err(TaintLockError::io_no_path)?;
    client.flush().await.map_err(TaintLockError::io_no_path)?;

    Ok((status_code, redacted_secrets.names))
}

async fn stream_chunked_response<R, W>(
    upstream: &mut R,
    client: &mut W,
    scrubber: &mut SlidingWindowScrubber,
    redacted_secrets: &mut ResponseAudit<'_>,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; STREAM_READ_BUF_SIZE];
    loop {
        let mut size_line = String::new();
        let n = upstream
            .read_line(&mut size_line)
            .await
            .map_err(TaintLockError::io_no_path)?;
        if n == 0 {
            return Err(TaintLockError::Proxy(
                "unexpected EOF before upstream zero chunk".to_string(),
            ));
        }
        let hex_str = size_line.trim().split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(hex_str, 16)
            .map_err(|_| TaintLockError::Proxy("malformed upstream chunk size".to_string()))?;
        if chunk_size == 0 {
            // Drain optional trailing headers until blank line.
            loop {
                let mut trailer = String::new();
                let tn = upstream
                    .read_line(&mut trailer)
                    .await
                    .map_err(TaintLockError::io_no_path)?;
                if tn == 0 {
                    return Err(TaintLockError::Proxy(
                        "unexpected EOF before upstream trailer end".to_string(),
                    ));
                }
                if trailer == "\r\n" {
                    break;
                }
            }
            break;
        }

        let mut remaining = chunk_size;
        while remaining > 0 {
            let to_read = remaining.min(buf.len());
            let read_n = upstream
                .read(&mut buf[..to_read])
                .await
                .map_err(TaintLockError::io_no_path)?;
            if read_n == 0 {
                return Err(TaintLockError::Proxy(
                    "unexpected EOF inside upstream chunk".to_string(),
                ));
            }
            remaining -= read_n;
            let scrubbed = scrubber.push_chunk(&buf[..read_n]);
            redacted_secrets.record(scrubbed.redacted_secrets)?;
            if !scrubbed.bytes.is_empty() {
                write_http_chunk(client, &scrubbed.bytes).await?;
            }
        }

        // Consume trailing CRLF after chunk data.
        let mut crlf = [0u8; 2];
        upstream
            .read_exact(&mut crlf)
            .await
            .map_err(TaintLockError::io_no_path)?;
    }
    Ok(())
}

async fn stream_fixed_length_response<R, W>(
    upstream: &mut R,
    mut remaining: u64,
    client: &mut W,
    scrubber: &mut SlidingWindowScrubber,
    redacted_secrets: &mut ResponseAudit<'_>,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; STREAM_READ_BUF_SIZE];
    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        let read_n = upstream
            .read(&mut buf[..to_read])
            .await
            .map_err(TaintLockError::io_no_path)?;
        if read_n == 0 {
            return Err(TaintLockError::Proxy(
                "unexpected EOF before declared upstream body length".to_string(),
            ));
        }
        remaining -= read_n as u64;
        let scrubbed = scrubber.push_chunk(&buf[..read_n]);
        redacted_secrets.record(scrubbed.redacted_secrets)?;
        if !scrubbed.bytes.is_empty() {
            write_http_chunk(client, &scrubbed.bytes).await?;
        }
    }
    Ok(())
}

async fn stream_eof_response<R, W>(
    upstream: &mut R,
    client: &mut W,
    scrubber: &mut SlidingWindowScrubber,
    redacted_secrets: &mut ResponseAudit<'_>,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; STREAM_READ_BUF_SIZE];
    loop {
        let read_n = upstream
            .read(&mut buf)
            .await
            .map_err(TaintLockError::io_no_path)?;
        if read_n == 0 {
            break;
        }
        let scrubbed = scrubber.push_chunk(&buf[..read_n]);
        redacted_secrets.record(scrubbed.redacted_secrets)?;
        if !scrubbed.bytes.is_empty() {
            write_http_chunk(client, &scrubbed.bytes).await?;
        }
    }
    Ok(())
}

async fn write_http_chunk<W: AsyncWrite + Unpin>(writer: &mut W, data: &[u8]) -> Result<()> {
    writer
        .write_all(format!("{:x}\r\n", data.len()).as_bytes())
        .await
        .map_err(TaintLockError::io_no_path)?;
    writer
        .write_all(data)
        .await
        .map_err(TaintLockError::io_no_path)?;
    writer
        .write_all(b"\r\n")
        .await
        .map_err(TaintLockError::io_no_path)?;
    writer.flush().await.map_err(TaintLockError::io_no_path)?;
    Ok(())
}

pub(crate) async fn read_http_request_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<Option<HttpRequestHead>> {
    let mut request_line = String::new();
    let n = reader
        .read_line(&mut request_line)
        .await
        .map_err(TaintLockError::io_no_path)?;
    if n == 0 {
        return Ok(None);
    }
    let mut total_bytes = n;
    let trimmed = request_line.trim_end_matches(['\r', '\n']);
    let mut parts = trimmed.split_whitespace();
    let Some(method) = parts.next() else {
        return Err(TaintLockError::Proxy("empty HTTP request line".to_string()));
    };
    let Some(target) = parts.next() else {
        return Err(TaintLockError::Proxy(
            "missing target in HTTP request line".to_string(),
        ));
    };
    let Some(version) = parts.next() else {
        return Err(TaintLockError::Proxy(
            "missing HTTP version in request line".to_string(),
        ));
    };
    if !version.starts_with("HTTP/1.") {
        return Err(TaintLockError::Proxy(format!(
            "unsupported HTTP version '{}'",
            version
        )));
    }

    let headers = read_headers(reader, &mut total_bytes).await?;
    Ok(Some(HttpRequestHead {
        method: method.to_string(),
        target: target.to_string(),
        headers,
    }))
}

async fn read_http_response_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<HttpResponseHead> {
    let mut status_line = String::new();
    let n = reader
        .read_line(&mut status_line)
        .await
        .map_err(TaintLockError::io_no_path)?;
    if n == 0 {
        return Err(TaintLockError::Proxy(
            "upstream closed connection before response status line".to_string(),
        ));
    }
    let mut total_bytes = n;
    let trimmed = status_line.trim_end_matches(['\r', '\n']);
    let mut parts = trimmed.splitn(3, ' ');
    let _version = parts
        .next()
        .ok_or_else(|| TaintLockError::Proxy("malformed upstream status line".to_string()))?;
    let status_code = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| TaintLockError::Proxy("invalid upstream status code".to_string()))?;
    let reason = parts.next().unwrap_or("OK").to_string();
    let headers = read_headers(reader, &mut total_bytes).await?;

    Ok(HttpResponseHead {
        status_code,
        reason,
        headers,
    })
}

async fn read_headers<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    total_bytes: &mut usize,
) -> Result<Vec<(String, String)>> {
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .await
            .map_err(TaintLockError::io_no_path)?;
        if n == 0 {
            return Err(TaintLockError::Proxy(
                "unexpected EOF while reading HTTP headers".to_string(),
            ));
        }
        *total_bytes += n;
        if *total_bytes > MAX_HEADER_BYTES {
            return Err(TaintLockError::Proxy(
                "HTTP header section exceeded 64 KiB limit".to_string(),
            ));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADER_COUNT {
            return Err(TaintLockError::Proxy(
                "HTTP header count exceeded limit".to_string(),
            ));
        }
        let Some((name, val)) = trimmed.split_once(':') else {
            return Err(TaintLockError::Proxy(
                "malformed HTTP header line".to_string(),
            ));
        };
        headers.push((name.trim().to_string(), val.trim().to_string()));
    }
    Ok(headers)
}

async fn read_http_body<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    headers: &[(String, String)],
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let is_chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });

    if is_chunked {
        let mut body = Vec::new();
        loop {
            let mut size_line = String::new();
            let n = reader
                .read_line(&mut size_line)
                .await
                .map_err(TaintLockError::io_no_path)?;
            if n == 0 {
                return Err(TaintLockError::Proxy(
                    "unexpected EOF in chunked request body".to_string(),
                ));
            }
            let hex = size_line.trim().split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(hex, 16)
                .map_err(|_| TaintLockError::Proxy("invalid request chunk size".to_string()))?;
            if size == 0 {
                let mut end = String::new();
                let _ = reader.read_line(&mut end).await;
                break;
            }
            if body.len().saturating_add(size) > max_bytes {
                return Err(TaintLockError::Proxy(
                    "request body exceeded maximum allowed size".to_string(),
                ));
            }
            let start = body.len();
            body.resize(start + size, 0);
            reader
                .read_exact(&mut body[start..])
                .await
                .map_err(TaintLockError::io_no_path)?;
            let mut crlf = [0u8; 2];
            reader
                .read_exact(&mut crlf)
                .await
                .map_err(TaintLockError::io_no_path)?;
        }
        return Ok(body);
    }

    if let Some((_, val)) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    {
        let len: usize = val
            .trim()
            .parse()
            .map_err(|_| TaintLockError::Proxy("invalid Content-Length header".to_string()))?;
        if len > max_bytes {
            return Err(TaintLockError::Proxy(
                "request Content-Length exceeded maximum allowed size".to_string(),
            ));
        }
        let mut body = vec![0u8; len];
        if len > 0 {
            reader
                .read_exact(&mut body)
                .await
                .map_err(TaintLockError::io_no_path)?;
        }
        return Ok(body);
    }

    Ok(Vec::new())
}

pub(crate) async fn write_error_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    reason: &str,
    message: &str,
) -> Result<()> {
    let body = format!("{}\n", message);
    let response = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        reason,
        body.len(),
        body
    );
    writer
        .write_all(response.as_bytes())
        .await
        .map_err(TaintLockError::io_no_path)?;
    writer.flush().await.map_err(TaintLockError::io_no_path)?;
    Ok(())
}

pub(crate) fn parse_authority(authority: &str, default_port: u16) -> Option<(String, u16)> {
    if authority.is_empty() || authority.contains('/') || authority.contains('@') {
        return None;
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        let port = port_str.parse::<u16>().ok()?;
        if host.is_empty() || port == 0 {
            return None;
        }
        Some((host.to_ascii_lowercase(), port))
    } else {
        Some((authority.to_ascii_lowercase(), default_port))
    }
}

fn parse_http_proxy_url(target: &str) -> Option<(String, u16, String)> {
    let rest = target.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = parse_authority(authority, 80)?;
    Some((host, port, path.to_string()))
}

// When configured, audit newly seen secret names before releasing the header or chunk.
struct ResponseAudit<'a> {
    audit: Option<(&'a ProxyState, &'a str, &'a str)>,
    names: Vec<String>,
}
impl ResponseAudit<'_> {
    fn record(&mut self, additions: Vec<String>) -> Result<()> {
        let start = self.names.len();
        for item in additions {
            if !self.names.contains(&item) {
                self.names.push(item);
            }
        }
        if self.names.len() > start {
            if let Some((state, host, request_ref)) = self.audit {
                state.record_audit(
                    "http_response_scrubbed",
                    OwaspTag::Asi02,
                    AuditDecision::Info,
                    json!({
                        "host": host,
                        "redacted_secrets": &self.names[start..],
                        "request_ref": request_ref
                    }),
                )?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod response_tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn unavailable_audit_aborts_before_response_head() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit");
        let state = ProxyState {
            intercept_hosts: BTreeSet::new(),
            tunnel_hosts: BTreeSet::new(),
            vault: Arc::new(SecretVault::empty()),
            ca: Arc::new(SessionCa::generate().unwrap()),
            audit: Some(Arc::new(Mutex::new(AuditLogger::open(&path).unwrap()))),
            taint: None,
            approval_gate: Arc::new(NonInteractiveDenyGate),
            tls_connector: TlsConnector::from(build_upstream_tls_config(&[]).unwrap()),
            session_id: "fixture".into(),
            max_request_body_bytes: 1024,
        };
        std::fs::remove_file(path).unwrap();
        let (result, output) = relay("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", || {
            state.record_audit("fixture", OwaspTag::None, AuditDecision::Allow, json!({}))
        })
        .await;
        assert!(result.is_err());
        assert!(output.is_empty());
    }

    async fn relay(
        input: &str,
        before_forward: impl FnOnce() -> Result<()>,
    ) -> (Result<(u16, Vec<String>)>, String) {
        let (mut source, upstream) = duplex(input.len());
        source.write_all(input.as_bytes()).await.unwrap();
        drop(source);

        let (mut client, mut sink) = duplex(1024);
        let rules = ScrubRuleSet::from_secrets([("MARKER", "fixture-marker")]);
        let mut output = String::new();
        let (result, read) = tokio::join!(
            async {
                let result = relay_and_scrub_response(
                    upstream,
                    &mut client,
                    "GET",
                    Arc::new(rules),
                    None,
                    before_forward,
                )
                .await;
                drop(client);
                result
            },
            sink.read_to_string(&mut output)
        );
        read.unwrap();
        (result, output)
    }

    #[tokio::test]
    async fn interim_103_then_200_forwards_both_scrubs_heads_and_returns_final_status() {
        let (result, output) = relay(
            "HTTP/1.1 103 Early Hints\r\nX-Hint: fixture-marker\r\n\
             Connection: keep-alive, X-Local\r\nKeep-Alive: timeout=5\r\nX-Local: local\r\n\r\n\
             HTTP/1.1 200 OK\r\nX-Final: fixture-marker\r\nContent-Length: 2\r\n\r\nok",
            || Ok(()),
        )
        .await;
        assert_eq!(result.unwrap(), (200, vec!["MARKER".to_string()]));
        assert_eq!(
            output,
            "HTTP/1.1 103 Early Hints\r\nX-Hint: [REDACTED:MARKER]\r\n\r\n\
             HTTP/1.1 200 OK\r\nX-Final: [REDACTED:MARKER]\r\nConnection: close\r\n\
             Transfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn interim_101_upgrade_is_rejected_fail_closed() {
        let (result, output) = relay("HTTP/1.1 101 Switching Protocols\r\n\r\n", || Ok(())).await;
        assert!(matches!(result, Err(TaintLockError::Proxy(_))));
        assert!(output.is_empty());
    }

    #[tokio::test]
    async fn excessive_interim_responses_fail_closed() {
        let head = "HTTP/1.1 102 Processing\r\n\r\n";
        let allowed = head.repeat(MAX_INTERIM_RESPONSES);
        let end = "HTTP/1.1 204 No Content\r\n\r\n";
        let (result, _) = relay(&format!("{allowed}{end}"), || Ok(())).await;
        assert_eq!(result.unwrap().0, 204);
        let (result, output) = relay(&format!("{allowed}{head}{end}"), || Ok(())).await;
        assert!(matches!(result, Err(TaintLockError::Proxy(_))));
        assert_eq!(output, allowed);
    }

    #[tokio::test]
    async fn truncated_content_length_fails_without_terminal_zero_chunk() {
        let (result, output) =
            relay("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab", || Ok(())).await;
        assert!(matches!(result, Err(TaintLockError::Proxy(_))));
        assert!(output.ends_with("2\r\nab\r\n"));
        assert!(!output.ends_with("0\r\n\r\n"));
    }

    #[tokio::test]
    async fn truncated_chunked_before_zero_chunk_or_trailer_end_fails_without_terminal_zero_chunk()
    {
        for body in ["2\r\nab\r\n", "2\r\nab\r\n0\r\n"] {
            let input = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{body}");
            let (result, output) = relay(&input, || Ok(())).await;
            assert!(matches!(result, Err(TaintLockError::Proxy(_))));
            assert!(output.ends_with("2\r\nab\r\n"));
            assert!(!output.contains("0\r\n\r\n"));
        }
    }

    #[tokio::test]
    async fn complete_chunked_and_close_delimited_responses_succeed_normally() {
        for input in [
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\n\r\nab",
        ] {
            let (result, output) = relay(input, || Ok(())).await;
            assert_eq!(result.unwrap().0, 200);
            assert!(output.ends_with("\r\n\r\n2\r\nab\r\n0\r\n\r\n"));
        }
    }

    #[tokio::test]
    async fn truncated_untrusted_response_preserves_taint_accounting() {
        let config = Config::from_yaml_str(
            r#"
version: 1
profile: {name: fixture, auth_mode: api-key}
egress: {intercept_hosts: [127.0.0.1]}
taint:
  on_untrusted_read:
    external_write: deny
    mcp_external_write: deny
    mcp_exec: deny
    shell_network_write: deny
sandbox: {workspace: ./fixture, deny_read: [./private], deny_write: [./private]}
audit: {path: ./unused, fail_closed: true}
"#,
        )
        .unwrap();
        let hints = "HTTP/1.1 103 Early Hints\r\n\r\n";
        for (input, suffix) in [
            (hints.to_string(), hints),
            (
                format!("{hints}HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab"),
                "2\r\nab\r\n",
            ),
        ] {
            let taint = TaintEngine::new(&config).unwrap();
            assert!(taint.snapshot().clean);
            let (result, output) = relay(&input, || {
                mark_http_reads(
                    &taint,
                    "http",
                    "127.0.0.1",
                    "GET",
                    "/",
                    false,
                    |_, _| Ok(()),
                )
            })
            .await;
            assert!(matches!(result, Err(TaintLockError::Proxy(_))));
            assert!(output.ends_with(suffix));
            let snapshot = taint.snapshot();
            assert!(snapshot.untrusted_read);
            assert_eq!(snapshot.sources.len(), 1);
            assert_eq!(snapshot.sources[0].source, "GET http://127.0.0.1/");
        }
    }
}
