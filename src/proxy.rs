use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, ServerName};
use serde_json::json;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zeroize::Zeroizing;

use crate::audit::{AuditDecision, AuditEvent, AuditLogger, AuditRedactor, AuditSurface, OwaspTag};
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
use crate::vault::{
    DenialKind, PlannedSwap, RequestDenied, RequestPlan, RequestView, SecretVault, TokenFormat,
};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_HEADER_COUNT: usize = 128;
const MAX_INTERIM_RESPONSES: usize = 8;
const DEFAULT_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const STREAM_READ_BUF_SIZE: usize = 8 * 1024;
/// How much of a refused request is still read, so that its sender gets to see the reply.
const MAX_DRAIN_BYTES: u64 = 1024 * 1024;
const MAX_DRAIN_TIME: Duration = Duration::from_millis(500);
/// The evaluator's rule for a model host, which allows a request whatever the session has read.
const MODEL_HOST_RULE: &str = "tier0_llm_host";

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
    /// Vault sessions: names that may still be used for a model host after an untrusted read.
    pub tier0_credentials: BTreeSet<String>,
    /// Vault sessions: digest of the binding set, shown to whoever approves a credential use.
    pub binding_sha256: String,
    /// The port to connect to for intercepted HTTPS, in place of the one that was asked for. Only
    /// for tests, which cannot listen on ports 80 and 443.
    #[doc(hidden)]
    pub upstream_port: Option<u16>,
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
            tier0_credentials: BTreeSet::new(),
            binding_sha256: String::new(),
            upstream_port: None,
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
    llm_hosts: BTreeSet<String>,
    policy_sha256: String,
    tier0_credentials: BTreeSet<String>,
    binding_sha256: String,
    upstream_port: Option<u16>,
    /// Names already reported as having reached a model host's request body.
    labelled: Mutex<BTreeSet<String>>,
}

impl ProxyState {
    fn vault_mode(&self) -> bool {
        self.vault.format() == TokenFormat::Phantom
    }

    /// Record a name whose token was taken out of a request for a model host, once per session.
    fn record_labelled(&self, host: &str, names: &[String]) -> Result<()> {
        for name in names {
            let mut known = self.labelled.lock().unwrap_or_else(|err| err.into_inner());
            if known.insert(name.clone()) {
                self.record_audit(
                    "phantom_in_llm_context",
                    OwaspTag::None,
                    AuditDecision::Info,
                    json!({"name": name, "host": host}),
                )?;
            }
        }
        Ok(())
    }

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
        if let Some(audit) = &audit {
            let mut log = audit.lock().unwrap_or_else(|err| err.into_inner());
            log.redact_with(AuditRedactor::new(&config, &vault));
        }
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
            llm_hosts: config.egress.llm_hosts.iter().cloned().collect(),
            policy_sha256: config.decision_policy_sha256()?,
            tier0_credentials: options.tier0_credentials,
            binding_sha256: options.binding_sha256,
            upstream_port: options.upstream_port,
            labelled: Mutex::default(),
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
    let req = match read_request_head(&mut reader, &state.vault).await {
        Ok(Some(req)) => req,
        Ok(None) => return Ok(()),
        Err(HeadError::Other(err)) => return Err(err),
        Err(HeadError::Malformed(reason)) => {
            return refuse_malformed(reader, &state, None, reason).await
        }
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
    let sni = tls_stream.get_ref().1.server_name().map(str::to_string);
    let mut client_reader = BufReader::new(tls_stream);
    let mut req = match read_request_head(&mut client_reader, &state.vault).await {
        Ok(Some(req)) => req,
        Ok(None) => return Ok(()),
        Err(HeadError::Other(err)) => return Err(err),
        Err(HeadError::Malformed(reason)) => {
            return refuse_malformed(client_reader, &state, Some(host), reason).await
        }
    };
    // From here on the target is in origin-form, which is what rules are matched against.
    match agreed_target(&req, sni.as_deref(), host, port) {
        Ok(target) => req.target = target,
        Err(reason) => return refuse_authority(client_reader, &state, host, port, reason).await,
    }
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

    let planned = state.vault.plan_request(&RequestView {
        host,
        port: Some(port),
        method: &req.method,
        target: &req.target,
        headers: &req.headers,
        body: &req_body,
        llm_host: state.llm_hosts.contains(host),
    });
    let plan = match planned {
        Ok(plan) => plan,
        Err(denied) => {
            return refuse_by_vault(&mut client_stream, &state, host, &req, denied).await
        }
    };
    let names = plan.credential_names();
    let guarded = state.vault_mode() && !names.is_empty();
    if guarded && (sni.is_none() || host.parse::<IpAddr>().is_ok()) {
        let client = BufReader::new(client_stream);
        return refuse_authority(client, &state, host, port, "sni_required").await;
    }
    state.record_labelled(host, &plan.labelled)?;
    let RequestPlan { body, .. } = &plan;
    let req_body = body.as_deref().unwrap_or(&req_body);

    let request_ref = new_ref("req")?;
    let sink = HttpSink {
        request_ref: &request_ref,
        scheme: "https",
        host,
        port,
        method: &req.method,
        target: &req.target,
        body: req_body,
        credentials: match state.vault_mode() {
            true => &names,
            false => &[],
        },
    };
    let mut permit = match enforce_http_taint_gate(&state, &sink).await? {
        Ok(permit) => permit,
        Err(reason) => return refuse_sink(&mut client_stream, &reason).await,
    };

    let authorized = json!({
        "scheme": "https",
        "host": host,
        "method": req.method,
        "path": path_of(&req.target),
        "injected_secrets": names,
        "request_ref": request_ref
    });
    let record_authorized = || {
        state.record_audit(
            "http_request_authorized",
            OwaspTag::None,
            AuditDecision::Allow,
            authorized.clone(),
        )
    };
    if !guarded {
        record_authorized()?;
    }
    let upstream_port = state.upstream_port.unwrap_or(port);
    let upstream_tcp = match TcpStream::connect((host, upstream_port)).await {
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

    // A credential is used only if what the verdict was based on still holds at this moment.
    if guarded {
        if let Err(reason) = reauthorize(&state, &sink, &mut permit).await? {
            return refuse_sink(&mut client_stream, &reason).await;
        }
        if let Err(err) = record_authorized() {
            refuse_sink(&mut client_stream, "the audit log is not available").await?;
            return Err(err);
        }
        if let Err(reason) = still_permitted(&state, &sink, &permit)? {
            return refuse_sink(&mut client_stream, &reason).await;
        }
    }

    let scrub_rules = send_upstream_request(
        &mut upstream_tls,
        &OutgoingRequest {
            scheme: "https",
            host,
            port,
            method: &req.method,
            target: &req.target,
            headers: &req.headers,
            body: req_body,
        },
        &state.vault,
        plan.swaps(),
    )
    .await?;

    let relayed = relay_and_scrub_response(
        upstream_tls,
        &mut client_stream,
        &req.method,
        scrub_rules,
        state.vault.has_binding_for(host),
        Some((&state, host, &request_ref)),
        || {
            record_http_taint_effects(
                &state,
                &request_ref,
                "https",
                host,
                &req.method,
                &req.target,
                !names.is_empty(),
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
    let planned = state.vault.plan_request(&RequestView {
        host: &host,
        port: None,
        method: &req.method,
        target: &origin_target,
        headers: &req.headers,
        body: &body,
        llm_host: state.llm_hosts.contains(&host),
    });
    let plan = match planned {
        Ok(plan) if !plan.swaps().is_empty() => {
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
        Ok(plan) => plan,
        Err(denied) => {
            state.record_audit(
                denied.kind.event(),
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
    state.record_labelled(&host, &plan.labelled)?;
    let body = plan.body.as_deref().unwrap_or(&body);

    let request_ref = new_ref("req")?;
    let sink = HttpSink {
        request_ref: &request_ref,
        scheme: "http",
        host: &host,
        port,
        method: &req.method,
        target: &origin_target,
        body,
        credentials: &[],
    };
    if let Err(reason) = enforce_http_taint_gate(&state, &sink).await? {
        return refuse_sink(&mut client, &reason).await;
    }

    state.record_audit(
        "http_request_authorized",
        OwaspTag::None,
        AuditDecision::Allow,
        json!({
            "scheme": "http",
            "host": host,
            "method": req.method,
            "path": path_of(&origin_target),
            "injected_secrets": plan.credential_names(),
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

    let scrub_rules = send_upstream_request(
        &mut upstream,
        &OutgoingRequest {
            scheme: "http",
            host: &host,
            port,
            method: &req.method,
            target: &origin_target,
            headers: &req.headers,
            body,
        },
        &state.vault,
        &[],
    )
    .await?;

    let relayed = relay_and_scrub_response(
        upstream,
        &mut client,
        &req.method,
        scrub_rules,
        state.vault.has_binding_for(&host),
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

fn path_of(target: &str) -> &str {
    target.split('?').next().unwrap_or_default()
}

fn host_header(headers: &[(String, String)]) -> Option<&(String, String)> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("host"))
}

/// The origin-form of a request target, if the client meant the same server everywhere: in the
/// tunnel it asked for, in the TLS handshake, in the target and in the `Host` header.
fn agreed_target(
    req: &HttpRequestHead,
    sni: Option<&str>,
    host: &str,
    port: u16,
) -> std::result::Result<String, &'static str> {
    if sni.is_some_and(|name| !name.eq_ignore_ascii_case(host)) {
        return Err("sni_mismatch");
    }
    let same = |authority: &str| {
        parse_authority(authority, 443).is_some_and(|(name, at)| name == host && at == port)
    };
    let (_, given) = host_header(&req.headers).ok_or("host_header_missing")?;
    if !same(given) {
        return Err("host_header_mismatch");
    }
    if req.target.starts_with('/') {
        return Ok(req.target.clone());
    }
    let (scheme, rest) = req.target.split_once("://").ok_or("target_form")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    if !scheme.eq_ignore_ascii_case("https") || !same(authority) {
        return Err("target_mismatch");
    }
    match path.starts_with('/') {
        true => Ok(path.to_string()),
        false => Ok(format!("/{path}")),
    }
}

/// Answer a request that is not read to its end. Without reading on for a moment, the unread part
/// would reset the connection and the reply could be lost.
async fn refuse_unread<S: AsyncRead + AsyncWrite + Unpin>(
    client: BufReader<S>,
    status: u16,
    reason: &str,
    message: &str,
) -> Result<()> {
    let mut stream = client.into_inner();
    write_error_response(&mut stream, status, reason, message).await?;
    let _ = stream.shutdown().await;
    let mut rest = stream.take(MAX_DRAIN_BYTES);
    let mut nowhere = tokio::io::sink();
    let _ = tokio::time::timeout(MAX_DRAIN_TIME, tokio::io::copy(&mut rest, &mut nowhere)).await;
    Ok(())
}

async fn refuse_malformed<S: AsyncRead + AsyncWrite + Unpin>(
    client: BufReader<S>,
    state: &ProxyState,
    host: Option<&str>,
    reason: &str,
) -> Result<()> {
    state.record_audit(
        "malformed_request_denied",
        OwaspTag::None,
        AuditDecision::Deny,
        json!({"host": host, "reason": reason}),
    )?;
    refuse_unread(client, 400, "Bad Request", &format!("taintlock: {reason}")).await
}

async fn refuse_authority<S: AsyncRead + AsyncWrite + Unpin>(
    client: BufReader<S>,
    state: &ProxyState,
    host: &str,
    port: u16,
    reason: &str,
) -> Result<()> {
    state.record_audit(
        "authority_mismatch_denied",
        OwaspTag::Asi02,
        AuditDecision::Deny,
        json!({"host": host, "port": port, "reason": reason}),
    )?;
    let message = match reason {
        "sni_required" => "a credential is used only for a host name that the TLS handshake names",
        _ => "the tunnel, the TLS handshake, the target and the Host header name different servers",
    };
    refuse_unread(
        client,
        421,
        "Misdirected Request",
        &format!("taintlock: {reason}: {message}"),
    )
    .await
}

async fn refuse_by_vault<W: AsyncWrite + Unpin>(
    client: &mut W,
    state: &ProxyState,
    host: &str,
    req: &HttpRequestHead,
    denied: RequestDenied,
) -> Result<()> {
    let path = path_of(&req.target);
    // An escaped path could hide the very text it is refused for.
    let path = (!state.vault_mode() || !path.contains(['%', '\\'])).then_some(path);
    let tag = match denied.kind {
        DenialKind::Injection => OwaspTag::Asi02,
        DenialKind::EncodedPhantom => OwaspTag::Asi01,
    };
    state.record_audit(
        denied.kind.event(),
        tag,
        AuditDecision::Deny,
        json!({
            "host": host,
            "method": req.method,
            "path": path,
            "secret": denied.secret_name,
            "reason": denied.reason
        }),
    )?;
    refuse_sink(client, &denied.reason).await
}

async fn refuse_sink<W: AsyncWrite + Unpin>(client: &mut W, reason: &str) -> Result<()> {
    write_error_response(client, 403, "Forbidden", &format!("taintlock: {reason}")).await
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

/// An outgoing request as the taint gate sees it.
struct HttpSink<'a> {
    request_ref: &'a str,
    scheme: &'a str,
    host: &'a str,
    port: u16,
    method: &'a str,
    target: &'a str,
    body: &'a [u8],
    /// Vault sessions: the credentials the request would use.
    credentials: &'a [String],
}

impl HttpSink<'_> {
    fn action(&self, state: &ProxyState) -> SinkAction {
        let path = path_of(self.target);
        let (summary, payload) = if self.credentials.is_empty() {
            let summary = format!(
                "{} {}://{}{} ({} bytes)",
                self.method,
                self.scheme,
                self.host,
                path,
                self.body.len()
            );
            (summary, self.body)
        } else {
            let query = self.target.len() - path.len();
            let summary = format!(
                "{} {}:{} with credential {}; query {} bytes, body {} bytes; policy {}, bindings {}",
                self.method,
                self.host,
                self.port,
                self.credentials.join(", "),
                query.saturating_sub(1),
                self.body.len(),
                state.policy_sha256,
                state.binding_sha256,
            );
            // Without a body, the target is all that the request can carry out.
            let payload = match self.body.is_empty() {
                true => self.target.as_bytes(),
                false => self.body,
            };
            (summary, payload)
        };
        SinkAction {
            surface: AuditSurface::Http,
            kind: SinkKind::ExternalHttpWrite,
            target: self.host.to_string(),
            method: self.method.to_string(),
            path: path.to_string(),
            summary,
            payload_sha256: Some(sha256_hex(payload)),
        }
    }

    fn details(&self, action_sha256: &str) -> serde_json::Value {
        let mut details = json!({
            "host": self.host,
            "method": self.method,
            "path": path_of(self.target),
            "action_sha256": action_sha256,
            "request_ref": self.request_ref
        });
        if !self.credentials.is_empty() {
            details["credential_use"] = json!(self.credentials);
        }
        details
    }
}

/// The taint state an allowing verdict was based on. `None` if the request was not submitted.
struct Permit {
    revision: Option<u64>,
}

/// Submit a request that changes something, or that would use a credential of a vault session.
async fn enforce_http_taint_gate(
    state: &Arc<ProxyState>,
    sink: &HttpSink<'_>,
) -> Result<std::result::Result<Permit, String>> {
    let uses_credential = !sink.credentials.is_empty();
    let Some(taint) = state.taint.as_ref() else {
        if uses_credential {
            let reason = "no taint state decides about this credential".to_string();
            state.record_audit(
                "secret_injection_denied",
                OwaspTag::Asi02,
                AuditDecision::Deny,
                json!({"host": sink.host, "method": sink.method, "reason": reason}),
            )?;
            return Ok(Err(reason));
        }
        return Ok(Ok(Permit { revision: None }));
    };
    if !is_mutating_http_method(sink.method) && !uses_credential {
        return Ok(Ok(Permit { revision: None }));
    }

    let action = sink.action(state);
    let taint_clone = Arc::clone(taint);
    let gate_clone = Arc::clone(&state.approval_gate);
    let outcome = tokio::task::spawn_blocking(move || {
        taint_clone.enforce_sink_recorded(&action, gate_clone.as_ref())
    })
    .await;
    let Ok((record, outcome)) = outcome else {
        return Ok(Err("internal approval gate failure".to_string()));
    };

    match outcome {
        SinkEnforcementOutcome::Allowed {
            via_approval,
            cleared_taint,
            action_sha256,
        } => {
            if cleared_taint {
                let mut details = sink.details(&action_sha256);
                details["taint_state_seq"] = json!(record.cleared_state_seq);
                state.record_audit(
                    "taint_cleared_by_human",
                    OwaspTag::None,
                    AuditDecision::Allow,
                    details,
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
                record.annotate(sink.details(&action_sha256)),
            )?;
            let refused = (record.decision.rule_id == MODEL_HOST_RULE
                && record.flags.untrusted_read)
                .then(|| {
                    sink.credentials
                        .iter()
                        .find(|n| !state.tier0_credentials.contains(*n))
                })
                .flatten();
            if let Some(name) = refused {
                let reason = format!(
                    "the session has read untrusted content, and {name} has no consent for model \
                     hosts; start with --vault-tier0-credential {name} to allow it"
                );
                state.record_audit(
                    "vault_tier0_credential_denied",
                    OwaspTag::Asi01,
                    AuditDecision::Deny,
                    json!({
                        "host": sink.host,
                        "method": sink.method,
                        "credential_use": sink.credentials,
                        "secret": name,
                        "request_ref": sink.request_ref
                    }),
                )?;
                return Ok(Err(reason));
            }
            Ok(Ok(Permit {
                revision: Some(record.cleared_state_seq.unwrap_or(record.taint_state_seq)),
            }))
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
            let mut details = sink.details(&action_sha256);
            details["reason"] = json!(reason);
            state.record_audit(
                "taint_sink_denied",
                OwaspTag::Asi01,
                AuditDecision::Deny,
                record.annotate(details),
            )?;
            Ok(Err(reason))
        }
    }
}

/// Whether the gates are open and nothing was read or cleared since the verdict.
fn still_permitted(
    state: &ProxyState,
    sink: &HttpSink<'_>,
    permit: &Permit,
) -> Result<std::result::Result<(), String>> {
    let taint = state.taint.as_ref();
    let closure = taint.and_then(|taint| taint.gate_closure());
    let revision = taint.map(|taint| taint.revision());
    if closure.is_none() && revision.is_some() && revision == permit.revision {
        return Ok(Ok(()));
    }
    let reason = match closure {
        Some(closure) => closure.as_str(),
        None => "the session's state changed while the request was being sent",
    };
    state.record_audit(
        "swap_state_changed_denied",
        OwaspTag::Asi01,
        AuditDecision::Deny,
        json!({
            "host": sink.host,
            "method": sink.method,
            "credential_use": sink.credentials,
            "reason": reason,
            "request_ref": sink.request_ref
        }),
    )?;
    Ok(Err(reason.to_string()))
}

/// Check a verdict right before a credential is used. If the session changed since, the request is
/// decided once more; if it changed again after that, the request is refused.
async fn reauthorize(
    state: &Arc<ProxyState>,
    sink: &HttpSink<'_>,
    permit: &mut Permit,
) -> Result<std::result::Result<(), String>> {
    let taint = state.taint.as_ref();
    let changed = taint.is_some_and(|taint| {
        taint.gate_closure().is_none() && Some(taint.revision()) != permit.revision
    });
    if changed {
        match enforce_http_taint_gate(state, sink).await? {
            Ok(again) => *permit = again,
            Err(reason) => return Ok(Err(reason)),
        }
    }
    still_permitted(state, sink, permit)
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

struct OutgoingRequest<'a> {
    scheme: &'a str,
    host: &'a str,
    port: u16,
    method: &'a str,
    target: &'a str,
    headers: &'a [(String, String)],
    body: &'a [u8],
}

/// Header fields the proxy writes itself. The client's own are not forwarded.
const REGENERATED_HEADERS: [&str; 7] = [
    "proxy-connection",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "content-length",
    "accept-encoding",
    "host",
];

impl OutgoingRequest<'_> {
    /// Hand every piece of the request to `put`, with the values of `swapped` in their places.
    fn write(&self, swapped: &[(usize, Zeroizing<String>)], put: &mut dyn FnMut(&[u8])) {
        put(format!("{} {} HTTP/1.1\r\n", self.method, self.target).as_bytes());
        put(b"Host: ");
        put(self.host.as_bytes());
        if !matches!((self.scheme, self.port), ("https", 443) | ("http", 80)) {
            put(format!(":{}", self.port).as_bytes());
        }
        put(b"\r\n");
        for (index, (name, value)) in self.headers.iter().enumerate() {
            let own = |field: &str| name.eq_ignore_ascii_case(field);
            if REGENERATED_HEADERS.iter().any(|field| own(field)) {
                continue;
            }
            let secret = swapped.iter().find(|(header, _)| *header == index);
            put(name.as_bytes());
            put(b": ");
            put(secret.map_or(value.as_bytes(), |(_, value)| value.as_bytes()));
            put(b"\r\n");
        }
        // Request identity encoding so the sliding-window scrubber inspects uncompressed payloads.
        put(b"Accept-Encoding: identity\r\n");
        put(b"Connection: close\r\n");
        if !self.body.is_empty() || matches!(self.method, "POST" | "PUT" | "PATCH") {
            put(format!("Content-Length: {}\r\n", self.body.len()).as_bytes());
        }
        put(b"\r\n");
        put(self.body);
    }
}

/// Send a request, with the planned secrets in their headers. This is the only place where a secret
/// is written to a connection. Returns the rules for scrubbing the response.
async fn send_upstream_request<W: AsyncWrite + Unpin>(
    upstream: &mut W,
    request: &OutgoingRequest<'_>,
    vault: &SecretVault,
    swaps: &[PlannedSwap],
) -> Result<Arc<ScrubRuleSet>> {
    let swapped: Vec<_> = swaps
        .iter()
        .map(|swap| (SecretVault::swap_header(swap), vault.materialize(swap)))
        .collect();
    // The buffer gets its final size first, so that it does not grow and leave copies behind.
    let mut size = 0;
    request.write(&swapped, &mut |part| size += part.len());
    let mut wire = Zeroizing::new(Vec::with_capacity(size));
    request.write(&swapped, &mut |part| wire.extend_from_slice(part));
    debug_assert_eq!(wire.len(), size);

    upstream
        .write_all(&wire)
        .await
        .map_err(TaintLockError::io_no_path)?;
    upstream.flush().await.map_err(TaintLockError::io_no_path)?;
    // `wire` and `swapped` are wiped here, before anything of the response is read.
    drop(wire);
    let rules = vault.scrub_rules();
    let values = swaps.iter().zip(&swapped).flat_map(|(swap, (_, value))| {
        let basic = value.strip_prefix("Basic ");
        let whole =
            (basic.is_some() || vault.format() == TokenFormat::Phantom).then_some(&***value);
        [whole, basic]
            .into_iter()
            .flatten()
            .map(|text| (swap.secret_name(), text))
    });
    let mut values = values.peekable();
    Ok(match values.peek() {
        Some(_) => Arc::new(rules.with_exact(values)),
        None => rules,
    })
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
    let (reason, hits) = rules.scrub_str(&resp.reason);
    redacted_secrets.record(hits)?;
    head_bytes.extend_from_slice(format!("HTTP/1.1 {} {reason}\r\n", resp.status_code).as_bytes());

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

        // A name is not text that can be replaced in place, so such a field is left out.
        let (_, hits) = rules.scrub_str(name);
        if !hits.is_empty() {
            redacted_secrets.record(hits)?;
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

/// Why the body of a response cannot be searched, if it is encoded.
fn encoded_body(resp: &HttpResponseHead) -> Option<&'static str> {
    let codings = |field: &'static str| {
        let fields = resp.headers.iter();
        fields
            .filter(move |(name, _)| name.eq_ignore_ascii_case(field))
            .flat_map(|(_, value)| value.split(','))
            .map(|coding| coding.trim().to_ascii_lowercase())
            .filter(|coding| !coding.is_empty())
    };
    if codings("content-encoding").any(|coding| coding != "identity") {
        return Some("content_encoding");
    }
    let transfer: Vec<_> = codings("transfer-encoding").collect();
    (!transfer.is_empty() && transfer != ["chunked"]).then_some("transfer_encoding")
}

async fn relay_and_scrub_response<R, W>(
    upstream: R,
    client: &mut W,
    request_method: &str,
    rules: Arc<ScrubRuleSet>,
    // Whether a body that the scrubber cannot read is refused.
    refuse_encoded: bool,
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
        if let Some(reason) = encoded_body(&resp).filter(|_| refuse_encoded && !no_body) {
            if let Some((state, host, request_ref)) = audit {
                state.record_audit(
                    "compressed_response_refused",
                    OwaspTag::Asi02,
                    AuditDecision::Deny,
                    json!({"host": host, "reason": reason, "request_ref": request_ref}),
                )?;
            }
            write_error_response(
                client,
                502,
                "Bad Gateway",
                "taintlock: the upstream sent an encoded reply, which cannot be searched for secrets",
            )
            .await?;
            return Err(TaintLockError::Proxy(
                "encoded upstream reply refused".to_string(),
            ));
        }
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

/// Why no request could be read from a connection.
pub(crate) enum HeadError {
    /// The head breaks a rule that two readers could take in different ways.
    Malformed(&'static str),
    Other(TaintLockError),
}

impl From<TaintLockError> for HeadError {
    fn from(err: TaintLockError) -> Self {
        Self::Other(err)
    }
}

pub(crate) async fn read_http_request_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<Option<HttpRequestHead>> {
    match read_strict_head(reader).await {
        Ok(head) => Ok(head),
        Err(HeadError::Other(err)) => Err(err),
        Err(HeadError::Malformed(reason)) => Err(TaintLockError::Proxy(reason.to_string())),
    }
}

/// Read a request head and refuse one that repeats a header a secret can be put into.
async fn read_request_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    vault: &SecretVault,
) -> std::result::Result<Option<HttpRequestHead>, HeadError> {
    let head = read_strict_head(reader).await?;
    let headers = head.iter().flat_map(|head| &head.headers);
    let mut bound = BTreeSet::new();
    for (name, _) in headers.filter(|(name, _)| vault.binds_header(name)) {
        if !bound.insert(name.to_ascii_lowercase()) {
            return Err(HeadError::Malformed(
                "a header for a credential is repeated",
            ));
        }
    }
    Ok(head)
}

async fn read_strict_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> std::result::Result<Option<HttpRequestHead>, HeadError> {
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
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(HeadError::Malformed(
            "the request line has a control character",
        ));
    }
    let mut parts = trimmed.split_whitespace();
    let Some(method) = parts.next() else {
        return Err(TaintLockError::Proxy("empty HTTP request line".to_string()).into());
    };
    let Some(target) = parts.next() else {
        return Err(
            TaintLockError::Proxy("missing target in HTTP request line".to_string()).into(),
        );
    };
    let Some(version) = parts.next() else {
        return Err(
            TaintLockError::Proxy("missing HTTP version in request line".to_string()).into(),
        );
    };
    if !version.starts_with("HTTP/1.") {
        return Err(
            TaintLockError::Proxy(format!("unsupported HTTP version '{}'", version)).into(),
        );
    }

    let headers = read_header_lines(reader, &mut total_bytes, check_request_line).await?;
    check_request_headers(&headers).map_err(HeadError::Malformed)?;
    Ok(Some(HttpRequestHead {
        method: method.to_string(),
        target: target.to_string(),
        headers,
    }))
}

/// Check a header line of a request as it was sent, with its line end.
fn check_request_line(line: &str) -> std::result::Result<(), HeadError> {
    let line = line.strip_suffix('\n').unwrap_or(line);
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line.is_empty() {
        return Ok(());
    }
    if line.starts_with([' ', '\t']) {
        return Err(HeadError::Malformed("a header is folded over two lines"));
    }
    let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    let name = line.split_once(':').map_or("", |(name, _)| name);
    if name.is_empty() || !name.bytes().all(token) {
        return Err(HeadError::Malformed("a header name is not valid"));
    }
    if line.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        return Err(HeadError::Malformed("a header has a control character"));
    }
    Ok(())
}

/// Check what the headers of a request say together about its server and its length.
fn check_request_headers(headers: &[(String, String)]) -> std::result::Result<(), &'static str> {
    let values = |field: &str| -> Vec<&str> {
        let named = headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(field));
        named.map(|(_, value)| value.as_str()).collect()
    };
    if values("host").len() > 1 {
        return Err("there is more than one Host header");
    }
    let lengths = values("content-length");
    let codings = values("transfer-encoding");
    if lengths.len() > 1 {
        return Err("there is more than one Content-Length header");
    }
    if lengths
        .iter()
        .any(|v| v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("the Content-Length is not a number");
    }
    if !lengths.is_empty() && !codings.is_empty() {
        return Err("there is a Content-Length next to a Transfer-Encoding");
    }
    match codings.as_slice() {
        [] => Ok(()),
        [coding] if coding.eq_ignore_ascii_case("chunked") => Ok(()),
        _ => Err("the Transfer-Encoding is not chunked"),
    }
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
    let unchecked = |_: &str| Ok(());
    let headers = match read_header_lines(reader, &mut total_bytes, unchecked).await {
        Ok(headers) => headers,
        Err(HeadError::Other(err)) => return Err(err),
        Err(HeadError::Malformed(reason)) => return Err(TaintLockError::Proxy(reason.to_string())),
    };

    Ok(HttpResponseHead {
        status_code,
        reason,
        headers,
    })
}

async fn read_header_lines<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    total_bytes: &mut usize,
    check: impl Fn(&str) -> std::result::Result<(), HeadError>,
) -> std::result::Result<Vec<(String, String)>, HeadError> {
    let fail = |message: &str| Err(TaintLockError::Proxy(message.to_string()).into());
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .await
            .map_err(TaintLockError::io_no_path)?;
        if n == 0 {
            return fail("unexpected EOF while reading HTTP headers");
        }
        *total_bytes += n;
        if *total_bytes > MAX_HEADER_BYTES {
            return fail("HTTP header section exceeded 64 KiB limit");
        }
        check(&line)?;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADER_COUNT {
            return fail("HTTP header count exceeded limit");
        }
        let Some((name, val)) = trimmed.split_once(':') else {
            return fail("malformed HTTP header line");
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
            llm_hosts: BTreeSet::new(),
            policy_sha256: String::new(),
            tier0_credentials: BTreeSet::new(),
            binding_sha256: String::new(),
            upstream_port: None,
            labelled: Mutex::default(),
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
                    false,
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
