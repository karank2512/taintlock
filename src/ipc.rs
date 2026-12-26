use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::audit::{AuditDecision, AuditEvent, AuditLogger, AuditSurface, OwaspTag};
use crate::error::{Result, TaintLockError};
use crate::hook_policy::{HookAck, HookObserver, HookRefusal, HookSessionStart, HookToolCall};
use crate::taint::{
    constant_time_eq, mint_random_hex_token, ApprovalGate, SinkAction, SinkDecisionRecord,
    SinkEnforcementOutcome, TaintEngine, TaintSnapshot,
};

/// Environment variable pointing confined MCP proxies and shell shims to the supervisor UDS.
pub const IPC_SOCK_ENV: &str = "TAINTLOCK_IPC_SOCK";
/// Environment variable holding the child-scoped IPC session token (cannot clear taint).
pub const IPC_TOKEN_ENV: &str = "TAINTLOCK_IPC_TOKEN";
/// Environment variable naming the supervisor session.
pub const SESSION_ID_ENV: &str = "TAINTLOCK_SESSION_ID";

pub(crate) const MAX_IPC_LINE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpcRequest {
    pub token: String,
    pub op: IpcOp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum IpcOp {
    Status,
    MarkUntrusted {
        surface: AuditSurface,
        source: String,
    },
    MarkSensitive {
        surface: AuditSurface,
        source: String,
    },
    CheckSink {
        action: SinkAction,
        /// Exact argv of a shimmed shell command; required to persist a pending hold.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        argv: Option<Vec<String>>,
    },
    ClearTaint {
        #[serde(default)]
        admin_nonce: Option<String>,
    },
    /// A vendor session started with the hooks in place.
    ObserveHookSessionStart(HookSessionStart),
    /// A tool is about to run. Taint is raised and recorded before the answer.
    ObserveHookRead(HookToolCall),
    /// A tool finished. Never lowers taint.
    ObserveHookPostTool(HookToolCall),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpcResponse {
    pub status: u16,
    #[serde(default)]
    pub allowed: Option<bool>,
    #[serde(default)]
    pub action_sha256: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub snapshot: Option<TaintSnapshot>,
    /// Present only with status `202` (held as a SIMULATED pending action).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_id: Option<String>,
    /// Present only in the answer to an accepted hook event, which carries no snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook: Option<HookAck>,
}

impl IpcResponse {
    fn ok_snapshot(snapshot: TaintSnapshot) -> Self {
        Self {
            status: 200,
            allowed: None,
            action_sha256: None,
            reason: None,
            snapshot: Some(snapshot),
            pending_id: None,
            hook: None,
        }
    }

    fn hook(result: std::result::Result<HookAck, HookRefusal>) -> Self {
        match result {
            Ok(ack) => Self {
                status: 200,
                allowed: None,
                action_sha256: None,
                reason: None,
                snapshot: None,
                pending_id: None,
                hook: Some(ack),
            },
            Err(refusal) => Self::err(refusal.status, refusal.reason),
        }
    }

    fn err(status: u16, reason: impl Into<String>) -> Self {
        Self {
            status,
            allowed: Some(false),
            action_sha256: None,
            reason: Some(reason.into()),
            snapshot: None,
            pending_id: None,
            hook: None,
        }
    }
}

/// Handle to a running authenticated Unix domain socket IPC server.
pub struct IpcHandle {
    socket_path: PathBuf,
    client_token: Zeroizing<String>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl IpcHandle {
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Child-scoped authentication token (permits status, taint marking, and sink checks,
    /// but NEVER authorizes clearing taint).
    pub fn client_token(&self) -> &str {
        self.client_token.as_str()
    }

    /// Environment variables safe to pass to confined child helpers.
    /// Supervisor admin nonce is intentionally excluded.
    pub fn child_env_vars(&self) -> Vec<(&'static str, String)> {
        vec![
            (
                IPC_SOCK_ENV,
                self.socket_path.to_string_lossy().into_owned(),
            ),
            (IPC_TOKEN_ENV, self.client_token.as_str().to_string()),
        ]
    }

    /// Request shutdown, await the listener task and attempt to unlink the socket.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
        let _ = fs::remove_file(&self.socket_path);
    }
}

struct IpcState {
    client_token: Zeroizing<String>,
    taint: Arc<TaintEngine>,
    approval_gate: Arc<dyn ApprovalGate>,
    audit: Option<Arc<Mutex<AuditLogger>>>,
    session_id: String,
}

impl IpcState {
    fn record_audit(
        &self,
        surface: AuditSurface,
        event_type: &str,
        owasp_tag: OwaspTag,
        decision: AuditDecision,
        details: serde_json::Value,
    ) -> Result<()> {
        if let Some(audit) = &self.audit {
            crate::audit::append_shared(
                audit,
                AuditEvent {
                    session_id: self.session_id.clone(),
                    surface,
                    event_type: event_type.to_string(),
                    owasp_tag,
                    decision,
                    details,
                    timestamp: None,
                },
            )?;
        }
        Ok(())
    }

    fn deny_response(
        &self,
        action: &SinkAction,
        record: &SinkDecisionRecord,
        action_sha256: String,
        reason: String,
    ) -> IpcResponse {
        if self
            .record_audit(
                action.surface,
                "taint_sink_denied",
                OwaspTag::Asi01,
                AuditDecision::Deny,
                record.annotate(json!({
                    "target": action.target,
                    "method": action.method,
                    "path": action.path,
                    "action_sha256": action_sha256,
                    "reason": reason
                })),
            )
            .is_err()
        {
            return IpcResponse::err(503, "audit unavailable");
        }
        IpcResponse {
            status: 403,
            allowed: Some(false),
            action_sha256: Some(action_sha256),
            reason: Some(reason),
            snapshot: Some(self.taint.snapshot()),
            pending_id: None,
            hook: None,
        }
    }

    /// Persist a held action as a SIMULATED pending record, or fail closed to a denial.
    fn hold_or_deny(
        &self,
        action: &SinkAction,
        record: &SinkDecisionRecord,
        argv: Option<&[String]>,
        action_sha256: String,
        reason: String,
    ) -> IpcResponse {
        let Some(hold) = self.approval_gate.pending_hold() else {
            return self.deny_response(
                action,
                record,
                action_sha256,
                format!(
                    "SIMULATED pending store unavailable: no pending store configured; {reason}"
                ),
            );
        };
        let snapshot = self.taint.snapshot();
        let receipt =
            match hold.create_held(&self.session_id, action, &action_sha256, argv, &snapshot) {
                Ok(receipt) => receipt,
                Err(err) => {
                    return self.deny_response(
                        action,
                        record,
                        action_sha256,
                        format!("SIMULATED pending store unavailable: {err}"),
                    )
                }
            };
        let audited = self.record_audit(
            action.surface,
            crate::pending::HELD_EVENT_TYPE,
            OwaspTag::Asi01,
            AuditDecision::Prompt,
            record.annotate(json!({
                "pending_id": receipt.pending_id,
                "proposal_sha256": receipt.proposal_sha256,
                "action_sha256": action_sha256,
                "target": action.target,
                "method": action.method,
                "duplicate_hold": receipt.duplicate,
                "supersedes": receipt.supersedes,
                "simulated": true,
                "label": crate::pending::SIMULATED
            })),
        );
        // Require audit success when configured. Only new holds need a commit.
        let committed =
            audited.is_ok() && (receipt.duplicate || hold.commit(&receipt.pending_id).is_ok());
        if !committed {
            if !receipt.duplicate {
                let _ = hold.void_unaudited(&receipt.pending_id);
            }
            return self.deny_response(
                action,
                record,
                action_sha256,
                "SIMULATED pending store unavailable: the hold could not be audited or committed"
                    .to_string(),
            );
        }
        IpcResponse {
            status: 202,
            allowed: Some(false),
            action_sha256: Some(action_sha256),
            reason: Some(format!(
                "held as pending approval {} ({})",
                receipt.pending_id,
                crate::pending::SIMULATED_LABEL
            )),
            snapshot: Some(self.taint.snapshot()),
            pending_id: Some(receipt.pending_id),
            hook: None,
        }
    }
}

/// Supervisor-side authenticated Unix domain socket IPC hub for cross-surface taint sync.
pub struct IpcServer;

impl IpcServer {
    pub async fn start(
        socket_path: impl Into<PathBuf>,
        taint: Arc<TaintEngine>,
        approval_gate: Arc<dyn ApprovalGate>,
        audit: Option<Arc<Mutex<AuditLogger>>>,
        session_id: impl Into<String>,
    ) -> Result<IpcHandle> {
        let socket_path = socket_path.into();
        if let Some(parent) = socket_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|err| TaintLockError::io(parent, err))?;
            }
        }
        if socket_path.exists() {
            let _ = fs::remove_file(&socket_path);
        }

        let listener = UnixListener::bind(&socket_path)
            .map_err(|err| TaintLockError::io(&socket_path, err))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))
                .map_err(|err| TaintLockError::io(&socket_path, err))?;
        }

        let client_token = mint_random_hex_token(32)?;
        let state = Arc::new(IpcState {
            client_token: client_token.clone(),
            taint,
            approval_gate,
            audit,
            session_id: session_id.into(),
        });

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
                            Ok((stream, _addr)) => {
                                let conn_state = Arc::clone(&state);
                                tokio::spawn(async move {
                                    let _ = handle_ipc_connection(stream, conn_state).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(IpcHandle {
            socket_path,
            client_token,
            shutdown_tx,
            task,
        })
    }
}

async fn handle_ipc_connection(stream: UnixStream, state: Arc<IpcState>) -> Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut limited = BufReader::new(read_half.take((MAX_IPC_LINE_BYTES + 1) as u64));
    let mut line = String::new();
    let n = limited
        .read_line(&mut line)
        .await
        .map_err(TaintLockError::io_no_path)?;
    if n == 0 {
        return Ok(());
    }

    let response = if line.len() > MAX_IPC_LINE_BYTES {
        IpcResponse::err(400, "IPC request line exceeded maximum size")
    } else {
        match serde_json::from_str::<IpcRequest>(&line) {
            Ok(req) => process_ipc_request(req, &state).await,
            Err(err) => IpcResponse::err(400, format!("malformed IPC request: {}", err)),
        }
    };

    let mut encoded = serde_json::to_string(&response)
        .map_err(|err| TaintLockError::Ipc(format!("failed to encode IPC response: {}", err)))?;
    encoded.push('\n');
    write_half
        .write_all(encoded.as_bytes())
        .await
        .map_err(TaintLockError::io_no_path)?;
    write_half
        .flush()
        .await
        .map_err(TaintLockError::io_no_path)?;
    Ok(())
}

async fn process_ipc_request(req: IpcRequest, state: &Arc<IpcState>) -> IpcResponse {
    if req.token.is_empty()
        || !constant_time_eq(req.token.as_bytes(), state.client_token.as_bytes())
    {
        if state
            .record_audit(
                AuditSurface::Supervisor,
                "ipc_auth_denied",
                OwaspTag::Asi01,
                AuditDecision::Deny,
                json!({"reason": "invalid or missing IPC session token"}),
            )
            .is_err()
        {
            return IpcResponse::err(503, "audit unavailable");
        }
        return IpcResponse::err(403, "invalid or missing IPC session token");
    }

    match req.op {
        IpcOp::Status => IpcResponse::ok_snapshot(state.taint.snapshot()),
        IpcOp::MarkUntrusted { surface, source } => {
            if source.trim().is_empty() {
                return IpcResponse::err(400, "source must not be empty");
            }
            let state_seq = state.taint.mark_untrusted_read(surface, source.clone());
            if state
                .record_audit(
                    surface,
                    "taint_marked_untrusted",
                    OwaspTag::None,
                    AuditDecision::Info,
                    json!({"source": source, "taint_state_seq": state_seq}),
                )
                .is_err()
            {
                return IpcResponse::err(503, "audit unavailable");
            }
            IpcResponse::ok_snapshot(state.taint.snapshot())
        }
        IpcOp::MarkSensitive { surface, source } => {
            if source.trim().is_empty() {
                return IpcResponse::err(400, "source must not be empty");
            }
            let state_seq = state.taint.mark_sensitive_read(surface, source.clone());
            if state
                .record_audit(
                    surface,
                    "taint_marked_sensitive",
                    OwaspTag::None,
                    AuditDecision::Info,
                    json!({"source": source, "taint_state_seq": state_seq}),
                )
                .is_err()
            {
                return IpcResponse::err(503, "audit unavailable");
            }
            IpcResponse::ok_snapshot(state.taint.snapshot())
        }
        IpcOp::CheckSink { action, argv } => {
            let taint = Arc::clone(&state.taint);
            let gate = Arc::clone(&state.approval_gate);
            let action_clone = action.clone();
            let outcome = tokio::task::spawn_blocking(move || {
                taint.enforce_sink_recorded(&action_clone, gate.as_ref())
            })
            .await;
            let Ok((record, outcome)) = outcome else {
                return IpcResponse::err(500, "internal approval worker failure");
            };

            match outcome {
                SinkEnforcementOutcome::Allowed {
                    via_approval,
                    cleared_taint,
                    action_sha256,
                } => {
                    if cleared_taint
                        && state
                            .record_audit(
                                AuditSurface::Supervisor,
                                "taint_cleared_by_human",
                                OwaspTag::None,
                                AuditDecision::Allow,
                                json!({
                                    "action_sha256": action_sha256,
                                    "taint_state_seq": record.cleared_state_seq
                                }),
                            )
                            .is_err()
                    {
                        return IpcResponse::err(503, "audit unavailable");
                    }
                    if state
                        .record_audit(
                            action.surface,
                            if via_approval {
                                "taint_sink_approved_once"
                            } else {
                                "taint_sink_allowed"
                            },
                            OwaspTag::None,
                            AuditDecision::Allow,
                            record.annotate(json!({
                                "target": action.target,
                                "method": action.method,
                                "path": action.path,
                                "action_sha256": action_sha256
                            })),
                        )
                        .is_err()
                    {
                        return IpcResponse::err(503, "audit unavailable");
                    }
                    IpcResponse {
                        status: 200,
                        allowed: Some(true),
                        action_sha256: Some(action_sha256),
                        reason: None,
                        snapshot: Some(state.taint.snapshot()),
                        pending_id: None,
                        hook: None,
                    }
                }
                SinkEnforcementOutcome::Denied {
                    action_sha256,
                    reason,
                } => state.deny_response(&action, &record, action_sha256, reason),
                SinkEnforcementOutcome::Held {
                    action_sha256,
                    reason,
                } => {
                    let hold_state = Arc::clone(state);
                    let held = tokio::task::spawn_blocking(move || {
                        hold_state.hold_or_deny(
                            &action,
                            &record,
                            argv.as_deref(),
                            action_sha256,
                            reason,
                        )
                    })
                    .await;
                    held.unwrap_or_else(|_| {
                        IpcResponse::err(500, "internal pending worker failure")
                    })
                }
            }
        }
        IpcOp::ObserveHookSessionStart(start) => {
            observe_hook(state, move |hooks| hooks.session_start(&start)).await
        }
        IpcOp::ObserveHookRead(call) => {
            observe_hook(state, move |hooks| hooks.pre_tool(&call)).await
        }
        IpcOp::ObserveHookPostTool(call) => {
            observe_hook(state, move |hooks| hooks.post_tool(&call)).await
        }
        IpcOp::ClearTaint { admin_nonce } => {
            let provided = admin_nonce.as_deref().unwrap_or("");
            match state.taint.clear_taint_with_nonce(provided) {
                Ok(state_seq) => {
                    if state
                        .record_audit(
                            AuditSurface::Supervisor,
                            "taint_cleared_by_admin",
                            OwaspTag::None,
                            AuditDecision::Allow,
                            json!({"via": "ipc_admin_nonce", "taint_state_seq": state_seq}),
                        )
                        .is_err()
                    {
                        return IpcResponse::err(503, "audit unavailable");
                    }
                    IpcResponse::ok_snapshot(state.taint.snapshot())
                }
                Err(reason) => {
                    if state
                        .record_audit(
                            AuditSurface::Supervisor,
                            "taint_clear_denied",
                            OwaspTag::Asi01,
                            AuditDecision::Deny,
                            json!({"reason": reason}),
                        )
                        .is_err()
                    {
                        return IpcResponse::err(503, "audit unavailable");
                    }
                    IpcResponse::err(403, reason)
                }
            }
        }
    }
}

/// Handle a hook event off the async workers, because its records are synced to disk.
async fn observe_hook(
    state: &Arc<IpcState>,
    handle: impl FnOnce(HookObserver<'_>) -> std::result::Result<HookAck, HookRefusal> + Send + 'static,
) -> IpcResponse {
    let state = Arc::clone(state);
    tokio::task::spawn_blocking(move || {
        IpcResponse::hook(handle(HookObserver {
            engine: &state.taint,
            audit: state.audit.as_deref(),
            session_id: &state.session_id,
        }))
    })
    .await
    .unwrap_or_else(|_| IpcResponse::err(500, "internal hook worker failure"))
}

/// Client for communicating with the supervisor's Unix domain socket IPC hub.
#[derive(Debug, Clone)]
pub struct IpcClient {
    socket_path: PathBuf,
    token: String,
}

impl IpcClient {
    pub fn new(socket_path: impl Into<PathBuf>, token: impl Into<String>) -> Self {
        Self {
            socket_path: socket_path.into(),
            token: token.into(),
        }
    }

    pub async fn status(&self) -> Result<IpcResponse> {
        self.send(IpcOp::Status).await
    }

    pub async fn mark_untrusted(
        &self,
        surface: AuditSurface,
        source: impl Into<String>,
    ) -> Result<IpcResponse> {
        self.send(IpcOp::MarkUntrusted {
            surface,
            source: source.into(),
        })
        .await
    }

    pub async fn mark_sensitive(
        &self,
        surface: AuditSurface,
        source: impl Into<String>,
    ) -> Result<IpcResponse> {
        self.send(IpcOp::MarkSensitive {
            surface,
            source: source.into(),
        })
        .await
    }

    pub async fn check_sink(&self, action: SinkAction) -> Result<IpcResponse> {
        self.send(IpcOp::CheckSink { action, argv: None }).await
    }

    /// Check a shimmed shell command, sending its exact argv so a hold can be persisted.
    pub async fn check_shell_sink(
        &self,
        action: SinkAction,
        argv: Vec<String>,
    ) -> Result<IpcResponse> {
        self.send(IpcOp::CheckSink {
            action,
            argv: Some(argv),
        })
        .await
    }

    pub async fn clear_taint(&self, admin_nonce: Option<String>) -> Result<IpcResponse> {
        self.send(IpcOp::ClearTaint { admin_nonce }).await
    }

    async fn send(&self, op: IpcOp) -> Result<IpcResponse> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .map_err(|err| TaintLockError::io(&self.socket_path, err))?;

        let req = IpcRequest {
            token: self.token.clone(),
            op,
        };
        let mut encoded = serde_json::to_string(&req)
            .map_err(|err| TaintLockError::Ipc(format!("failed to encode IPC request: {}", err)))?;
        encoded.push('\n');

        stream
            .write_all(encoded.as_bytes())
            .await
            .map_err(TaintLockError::io_no_path)?;
        stream.flush().await.map_err(TaintLockError::io_no_path)?;

        let mut reader = BufReader::new(stream.take((MAX_IPC_LINE_BYTES + 1) as u64));
        let mut resp_line = String::new();
        let n = reader
            .read_line(&mut resp_line)
            .await
            .map_err(TaintLockError::io_no_path)?;
        if n == 0 {
            return Err(TaintLockError::Ipc(
                "supervisor closed IPC socket without response".to_string(),
            ));
        }

        serde_json::from_str::<IpcResponse>(&resp_line)
            .map_err(|err| TaintLockError::Ipc(format!("invalid IPC response JSON: {}", err)))
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    use crate::config::{AuthMode, Config};
    use crate::taint::{NonInteractiveDenyGate, SinkKind};

    #[tokio::test]
    async fn missing_log_denies_clean_sink() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit");
        let cfg = Config::from_yaml_str(&Config::starter_yaml(AuthMode::ApiKey)).unwrap();
        let state = Arc::new(IpcState {
            client_token: Zeroizing::new("fixture".into()),
            taint: Arc::new(TaintEngine::new(&cfg).unwrap()),
            approval_gate: Arc::new(NonInteractiveDenyGate),
            audit: Some(Arc::new(Mutex::new(AuditLogger::open(&path).unwrap()))),
            session_id: "fixture".into(),
        });
        let req = IpcRequest {
            token: "fixture".into(),
            op: IpcOp::CheckSink {
                action: SinkAction {
                    surface: AuditSurface::Shell,
                    kind: SinkKind::ShellNetworkWrite,
                    target: "fixture.invalid".into(),
                    method: "fixture".into(),
                    path: "/".into(),
                    summary: "fixture".into(),
                    payload_sha256: None,
                },
                argv: None,
            },
        };
        assert_eq!(
            process_ipc_request(req.clone(), &state).await.allowed,
            Some(true)
        );
        fs::remove_file(path).unwrap();
        let denied = process_ipc_request(req, &state).await;
        assert_eq!(denied.status, 503);
        assert_eq!(denied.allowed, Some(false));
    }
}
