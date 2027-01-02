use std::fs;
use std::future::Future;
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use zeroize::Zeroizing;

use crate::audit::{AuditDecision, AuditEvent, AuditLogger, AuditSurface, LockCutoff, OwaspTag};
use crate::error::{Result, TaintLockError};
use crate::hook_policy::{
    refuse, HookAck, HookObserver, HookRefusal, HookReply, HookSessionStart, HookSinkReply,
    HookSinkRequest, HookToolCall,
};
use crate::mcp_preview::{verify_mcp_payload_digest, ApprovalPreview};
use crate::scrubber::{ScrubRuleSet, SecretSpan};
use crate::taint::{
    constant_time_eq, mint_random_hex_token, ApprovalDecision, ApprovalGate, GateClosure,
    SinkAction, SinkDecisionRecord, SinkEnforcementOutcome, SinkKind, TaintEngine, TaintSnapshot,
    UNDELIVERED_APPROVAL_EVENT,
};

/// Environment variable pointing confined MCP proxies and shell shims to the supervisor UDS.
pub const IPC_SOCK_ENV: &str = "TAINTLOCK_IPC_SOCK";
/// Environment variable holding the child-scoped IPC session token (cannot clear taint).
pub const IPC_TOKEN_ENV: &str = "TAINTLOCK_IPC_TOKEN";
/// Environment variable naming the supervisor session.
pub const SESSION_ID_ENV: &str = "TAINTLOCK_SESSION_ID";

pub(crate) const MAX_IPC_LINE_BYTES: usize = 64 * 1024;
/// Maximum inbound IPC request line size; allows MCP write arguments up to the 8 MiB MCP limit.
const MAX_IPC_REQUEST_BYTES: usize = 9 * 1024 * 1024;
/// How long accepted connections may take to finish once the server stops accepting new ones.
const DRAIN_LIMIT: Duration = Duration::from_secs(2);
/// Connections served at one time. Any other is closed unread, which every client takes as a
/// refusal.
pub const MAX_CONNECTIONS: usize = 64;
/// How long a connection may take to send its request, and again to take its answer.
pub const TRANSFER_LIMIT: Duration = Duration::from_secs(3);
/// How long a client waits for one scrub request, with all its retries.
pub const SCRUB_LIMIT: Duration = Duration::from_secs(5);
/// How often a scrub request is sent again after the supervisor closed the connection unanswered,
/// which is how it turns away one connection too many.
const SCRUB_RETRIES: u32 = 2;
/// The most text that one scrub request carries.
const SCRUB_SEGMENT_BYTES: usize = 1024 * 1024;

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
        /// Exact canonical JSON of MCP `params.arguments`, verified against `action.payload_sha256`
        /// and used only for interactive terminal approval previews. Never persisted.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mcp_arguments: Option<String>,
        /// Optional canonical JSON object of extra MCP `params` keys besides `name` and `arguments`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mcp_extra_params: Option<String>,
    },
    ClearTaint {
        #[serde(default)]
        admin_nonce: Option<String>,
    },
    /// A vendor session started with the hooks in place.
    ObserveHookSessionStart(HookSessionStart),
    /// A tool is about to run. Taint is raised and recorded before the answer.
    ObserveHookRead(HookToolCall),
    /// A shell command in the text of a skill is about to run. Handled like a read, except that
    /// no event will say that it ended.
    ObserveHookSkillShell(HookToolCall),
    /// A tool finished. Never lowers taint.
    ObserveHookPostTool(HookToolCall),
    /// Whether the session has secrets to look for, and how far segments of a text must overlap.
    ScrubInfo,
    /// Find vaulted secrets in a text. The answer has offsets and names, and nothing is recorded.
    ScrubText {
        text: PrivateText,
    },
    /// Something arrived at a receiver. Decides it and uses up the admitted call it belongs to,
    /// in one step.
    ConsumeHookAdmission(HookSinkRequest),
}

impl IpcOp {
    /// Scrub requests change nothing and are not recorded, so losing one leaves no gap.
    fn only_scrubs(&self) -> bool {
        matches!(self, Self::ScrubInfo | Self::ScrubText { .. })
    }
}

/// A text that may hold a secret. Only its length is ever printed.
#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PrivateText(pub String);

impl std::fmt::Debug for PrivateText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PrivateText({} bytes)", self.0.len())
    }
}

/// A place in a text that holds a vaulted secret, in bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Redaction {
    pub start: u64,
    pub len: u64,
    pub secret: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Answers `scrub_text`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redactions: Option<Vec<Redaction>>,
    /// Answers `scrub_info`. Zero means that the session has no secrets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scrub_overlap: Option<u64>,
}

/// What a connection is answered with. An accepted hook event has a shape of its own.
#[derive(Debug, Serialize)]
#[serde(untagged)]
enum Answer {
    Hook(HookReply),
    HookSink(HookSinkReply),
    Other(IpcResponse),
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
            ..Self::default()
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
            ..Self::default()
        }
    }
}

/// The peer of a connection, while a person decides what it is answered.
pub(crate) struct Caller(Arc<StdUnixStream>);

impl Caller {
    pub(crate) fn of(link: &UnixStream) -> std::io::Result<Self> {
        let link = link.as_fd().try_clone_to_owned()?;
        Ok(Self(Arc::new(StdUnixStream::from(link))))
    }

    /// A check whether the peer can still receive. It asks the kernel with an empty write, which
    /// sends nothing and fails once the peer has closed its socket. A peer that only ended its own
    /// sending side still waits. The check does not keep the connection open, and after the
    /// connection ended here it says no.
    pub(crate) fn waits(&self) -> impl Fn() -> bool + Send + 'static {
        use std::io::ErrorKind::{Interrupted, WouldBlock};
        let link = Arc::downgrade(&self.0);
        move || {
            link.upgrade().is_some_and(|link| {
                let sent = link.as_ref().write(&[]);
                sent.map_or_else(|e| matches!(e.kind(), Interrupted | WouldBlock), |_| true)
            })
        }
    }

    /// `waits` for a client of `CONNECT`, which needs its sending side for the tunnel and may not
    /// use it before the answer. So one that ended it has gone, and that is all there is to see of a
    /// client behind a forwarder, which keeps its own receiving side open. Data ahead of the answer
    /// counts as gone too: an end behind it could not be seen, and the read here takes a byte of it.
    pub(crate) fn waits_for_tunnel(&self) -> impl Fn() -> bool + Send + 'static {
        let (link, receives) = (Arc::downgrade(&self.0), self.waits());
        move || {
            let nothing_sent = link.upgrade().is_some_and(|link| {
                // The socket does not block, because tokio opened it.
                let sent = link.as_ref().read(&mut [0]);
                sent.is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock)
            });
            nothing_sent && receives()
        }
    }
}

/// An approval that is committed and recorded, but not yet written to the peer.
struct Approval {
    action: SinkAction,
    action_sha256: String,
    record: SinkDecisionRecord,
    /// The labels that were cleared with it.
    cleared: Option<TaintSnapshot>,
}

/// Handle to a running authenticated Unix domain socket IPC server.
pub struct IpcHandle {
    socket_path: PathBuf,
    client_token: Zeroizing<String>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<usize>,
    state: Arc<IpcState>,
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

    /// Stop accepting connections, let the accepted ones finish for a bounded time, end the rest
    /// and attempt to unlink the socket. While they finish, marks and tool completions still count,
    /// and nothing new is admitted. Returns how many connections were ended now or cut off earlier:
    /// what they were about to report is unknown. No record is written through this server
    /// afterwards, and none that still waits for a locked audit log delays the end.
    pub async fn shutdown(self) -> usize {
        self.state.closing.store(true, Ordering::SeqCst);
        self.state.cutoff.set(Some(Instant::now() + DRAIN_LIMIT));
        let _ = self.shutdown_tx.send(true);
        // If the listener itself failed, nothing is known about its connections either.
        let ended = self.task.await.unwrap_or(1);
        self.state.seal();
        // The session's own last records get their usual time.
        self.state.cutoff.set(None);
        let _ = fs::remove_file(&self.socket_path);
        ended + self.state.cut_off.load(Ordering::SeqCst)
    }
}

struct IpcState {
    client_token: Zeroizing<String>,
    taint: Arc<TaintEngine>,
    approval_gate: Arc<dyn ApprovalGate>,
    audit: Option<Arc<Mutex<AuditLogger>>>,
    scrubber: Option<Arc<ScrubRuleSet>>,
    /// The tokens of a vault session, which are kept out of everything that is stored.
    token_rules: Option<Arc<ScrubRuleSet>>,
    session_id: String,
    /// Shutdown was requested: finish what was admitted, admit nothing new.
    closing: AtomicBool,
    /// Serializes non-hook state transitions against final sealing.
    lifecycle: Mutex<bool>,
    /// The session's record is final. Changed and read only under the lifecycle and audit locks.
    sealed: AtomicBool,
    /// Ends every wait for the lock of the audit log.
    cutoff: LockCutoff,
    /// Connections that were closed before they had sent a request or taken their answer.
    cut_off: AtomicUsize,
    /// Open connections that only asked for a scrub.
    scrubbing: AtomicUsize,
}

/// Counts a connection as one that only scrubs, for as long as it lives.
struct Scrubbing(Arc<IpcState>);

impl Scrubbing {
    fn begin(state: &Arc<IpcState>) -> Self {
        state.scrubbing.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(state))
    }
}

impl Drop for Scrubbing {
    fn drop(&mut self) {
        self.0.scrubbing.fetch_sub(1, Ordering::SeqCst);
    }
}

impl IpcState {
    fn hooks(&self) -> HookObserver<'_> {
        HookObserver {
            engine: &self.taint,
            audit: self.audit.as_deref(),
            session_id: &self.session_id,
        }
    }

    /// Make both records final: the ledger of hook calls and the audit log. An event holds the
    /// ledger or lifecycle lock from its first check to its last change, also while it waits for
    /// the log. It is thus over before sealing completes, or finds the session sealed and changes
    /// nothing.
    fn seal(&self) {
        self.taint.seal_hooks();
        let mut sealed = self
            .lifecycle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _held = self.audit.as_ref().map(|audit| audit.lock());
        self.taint.seal_state();
        *sealed = true;
        self.sealed.store(true, Ordering::SeqCst);
    }

    fn enter_unsealed(&self) -> Option<std::sync::MutexGuard<'_, bool>> {
        let guard = self
            .lifecycle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if *guard || self.sealed.load(Ordering::SeqCst) {
            return None;
        }
        Some(guard)
    }

    /// Append a record. A failure closes every gate of the session at once, because its later
    /// decisions could no longer be explained.
    fn record_audit(
        &self,
        surface: AuditSurface,
        event_type: &str,
        owasp_tag: OwaspTag,
        decision: AuditDecision,
        details: serde_json::Value,
    ) -> Result<()> {
        let Some(audit) = &self.audit else {
            return Ok(());
        };
        let event = AuditEvent {
            session_id: self.session_id.clone(),
            surface,
            event_type: event_type.to_string(),
            owasp_tag,
            decision,
            details,
            timestamp: None,
        };
        let written = match audit.lock() {
            // Work that outlived the drain. The session's outcome is already recorded.
            Ok(_) if self.sealed.load(Ordering::SeqCst) => {
                return Err(TaintLockError::Ipc("the session has ended".to_string()))
            }
            Ok(mut log) => log.append(event).map(|_| ()),
            Err(_) => Err(TaintLockError::Ipc("audit lock poisoned".to_string())),
        };
        if written.is_err() {
            self.taint.close_gates(GateClosure::AuditFailed);
        }
        written
    }

    /// The answer that carries `approval` could not be written, so the peer cannot have acted on it.
    /// Raise the labels that were cleared with it again, and record both.
    fn approval_undelivered(&self, approval: Approval) {
        let Approval {
            action,
            action_sha256,
            record,
            cleared,
        } = approval;
        // A session that has ended admits nothing any more, and its record is final.
        let Some(_guard) = self.enter_unsealed() else {
            return;
        };
        let restored = cleared.as_ref().map(|b| self.taint.restore_taint(b));
        let answer = match cleared {
            Some(_) => ApprovalDecision::ClearTaintAndAllow,
            None => ApprovalDecision::AllowOnce,
        };
        // A record that cannot be written closes the gates, so its error needs no handling here.
        let _ = self.record_audit(
            action.surface,
            UNDELIVERED_APPROVAL_EVENT,
            OwaspTag::Asi01,
            AuditDecision::Deny,
            record.annotate(json!({
                "target": action.target,
                "method": action.method,
                "path": action.path,
                "action_sha256": action_sha256,
                "human_answer": answer.as_str(),
                "reason": "the approval could not be delivered because the caller had gone"
            })),
        );
        for (state_seq, mark) in restored.into_iter().flatten() {
            let event_type = if mark.label == "UNTRUSTED_READ" {
                "taint_marked_untrusted"
            } else {
                "taint_marked_sensitive"
            };
            let _ = self.record_audit(
                mark.surface,
                event_type,
                OwaspTag::None,
                AuditDecision::Info,
                json!({"source": mark.source, "taint_state_seq": state_seq, "restored": true}),
            );
        }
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
                record.refusal_event(),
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
            ..IpcResponse::default()
        }
    }

    /// Whether storing the action would store a secret or a token of a vault session.
    fn holds_credential(&self, action: &SinkAction, argv: Option<&[String]>) -> bool {
        let Some(tokens) = &self.token_rules else {
            return false;
        };
        let fields = [
            &action.target,
            &action.method,
            &action.path,
            &action.summary,
        ];
        let mut texts = fields.into_iter().chain(argv.into_iter().flatten());
        texts.any(|text| {
            let found = |rules: &Arc<ScrubRuleSet>| rules.first_match(text.as_bytes()).is_some();
            found(tokens) || self.scrubber.as_ref().is_some_and(found)
        })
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
        if self.holds_credential(action, argv) {
            return self.deny_response(
                action,
                record,
                action_sha256,
                format!(
                    "SIMULATED pending store unavailable: the action names a vaulted credential, \
                     which is not stored; {reason}"
                ),
            );
        }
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
            ..IpcResponse::default()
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
        Self::start_with_scrubber(socket_path, taint, approval_gate, audit, None, session_id).await
    }

    pub async fn start_with_scrubber(
        socket_path: impl Into<PathBuf>,
        taint: Arc<TaintEngine>,
        approval_gate: Arc<dyn ApprovalGate>,
        audit: Option<Arc<Mutex<AuditLogger>>>,
        scrubber: Option<Arc<ScrubRuleSet>>,
        session_id: impl Into<String>,
    ) -> Result<IpcHandle> {
        Self::start_for_vault(
            socket_path,
            taint,
            approval_gate,
            audit,
            scrubber,
            None,
            session_id,
        )
        .await
    }

    /// Start the hub of a session. `token_rules` are those of a vault session.
    pub(crate) async fn start_for_vault(
        socket_path: impl Into<PathBuf>,
        taint: Arc<TaintEngine>,
        approval_gate: Arc<dyn ApprovalGate>,
        audit: Option<Arc<Mutex<AuditLogger>>>,
        scrubber: Option<Arc<ScrubRuleSet>>,
        token_rules: Option<Arc<ScrubRuleSet>>,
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
        let cutoff = match &audit {
            Some(audit) => audit
                .lock()
                .map_err(|_| TaintLockError::Ipc("audit lock poisoned".to_string()))?
                .cutoff(),
            None => LockCutoff::default(),
        };
        let state = Arc::new(IpcState {
            client_token: client_token.clone(),
            taint,
            approval_gate,
            audit,
            scrubber,
            token_rules: token_rules.filter(|rules| !rules.is_empty()),
            session_id: session_id.into(),
            closing: AtomicBool::new(false),
            lifecycle: Mutex::new(false),
            sealed: AtomicBool::new(false),
            cutoff,
            cut_off: AtomicUsize::new(0),
            scrubbing: AtomicUsize::new(0),
        });
        let shared = Arc::clone(&state);

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            let places = Arc::new(Semaphore::new(MAX_CONNECTIONS));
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
                                let Ok(place) = Arc::clone(&places).try_acquire_owned() else {
                                    state.cut_off.fetch_add(1, Ordering::SeqCst);
                                    continue;
                                };
                                let conn_state = Arc::clone(&state);
                                connections.spawn(async move {
                                    let _ = handle_ipc_connection(stream, conn_state).await;
                                    drop(place);
                                });
                            }
                            Err(_) => break,
                        }
                    }
                    Some(_) = connections.join_next() => {}
                }
            }
            drop(listener);
            let finish = async { while connections.join_next().await.is_some() {} };
            let _ = tokio::time::timeout(DRAIN_LIMIT, finish).await;
            // A scrub that was not answered is no missing report: its caller forwards nothing.
            let scrubbing = state.scrubbing.load(Ordering::SeqCst);
            let unfinished = connections.len().saturating_sub(scrubbing);
            connections.shutdown().await;
            unfinished
        });

        Ok(IpcHandle {
            socket_path,
            client_token,
            shutdown_tx,
            task,
            state: shared,
        })
    }
}

async fn handle_ipc_connection(stream: UnixStream, state: Arc<IpcState>) -> Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut limited = BufReader::new(read_half.take((MAX_IPC_REQUEST_BYTES + 1) as u64));
    let mut line = String::new();
    let n = in_time(&state, limited.read_line(&mut line)).await?;
    if n == 0 {
        return Ok(());
    }

    let mut approval = None;
    let mut scrubbing = None;
    let response = if line.len() > MAX_IPC_REQUEST_BYTES {
        Answer::Other(IpcResponse::err(
            400,
            "IPC request line exceeded maximum size",
        ))
    } else {
        match serde_json::from_str::<IpcRequest>(&line) {
            Ok(req) => {
                if req.op.only_scrubs() {
                    scrubbing = Some(Scrubbing::begin(&state));
                }
                drop(line);
                answer(req, &state, write_half.as_ref(), &mut approval).await
            }
            Err(err) => Answer::Other(IpcResponse::err(
                400,
                format!("malformed IPC request: {}", err),
            )),
        }
    };

    if scrubbing.is_some() {
        // A caller that does not take this answer withholds its text, and nothing is unaccounted for.
        let mut encoded = encode_line(&response)?;
        if encoded.len() > MAX_IPC_LINE_BYTES {
            let refusal = IpcResponse::err(413, "the text has too many matches");
            encoded = encode_line(&Answer::Other(refusal))?;
        }
        let transfer = async {
            write_half.write_all(encoded.as_bytes()).await?;
            write_half.flush().await
        };
        return match tokio::time::timeout(TRANSFER_LIMIT, transfer).await {
            Ok(done) => done.map_err(TaintLockError::io_no_path),
            Err(_) => Err(TaintLockError::Ipc("an IPC peer stalled".to_string())),
        };
    }

    let sent = send_answer(&state, &mut write_half, &response).await;
    // `Ok` means that the kernel took the whole answer into the peer's receive buffer. It does not
    // mean that the peer read it: one that gives up at that very moment leaves an approval on
    // record that it never acted on. Only a confirmation from the peer could tell the two apart.
    if let (Err(_), Some(approval)) = (&sent, approval) {
        state.approval_undelivered(approval);
    }
    sent
}

async fn send_answer(
    state: &IpcState,
    link: &mut (impl AsyncWriteExt + Unpin),
    answer: &Answer,
) -> Result<()> {
    let encoded = encode_line(answer)?;
    in_time(state, link.write_all(encoded.as_bytes())).await?;
    in_time(state, link.flush()).await
}

fn encode_line(answer: &Answer) -> Result<String> {
    let mut encoded = serde_json::to_string(answer)
        .map_err(|err| TaintLockError::Ipc(format!("failed to encode IPC response: {}", err)))?;
    encoded.push('\n');
    Ok(encoded)
}

/// One transfer of a connection. A peer that stalls it is cut off, and that is counted.
async fn in_time<T>(
    state: &IpcState,
    transfer: impl Future<Output = std::io::Result<T>>,
) -> Result<T> {
    match tokio::time::timeout(TRANSFER_LIMIT, transfer).await {
        Ok(done) => done.map_err(TaintLockError::io_no_path),
        Err(_) => {
            state.cut_off.fetch_add(1, Ordering::SeqCst);
            Err(TaintLockError::Ipc("an IPC peer stalled".to_string()))
        }
    }
}

/// Authenticate a request and hand it to the part that answers its kind. `approval` is set if the
/// answer carries one, which only counts once it is delivered over `link`.
async fn answer(
    req: IpcRequest,
    state: &Arc<IpcState>,
    link: &UnixStream,
    approval: &mut Option<Approval>,
) -> Answer {
    if req.token.is_empty()
        || !constant_time_eq(req.token.as_bytes(), state.client_token.as_bytes())
    {
        let audited = state.record_audit(
            AuditSurface::Supervisor,
            "ipc_auth_denied",
            OwaspTag::Asi01,
            AuditDecision::Deny,
            json!({"reason": "invalid or missing IPC session token"}),
        );
        return Answer::Other(match audited {
            Ok(()) => IpcResponse::err(403, "invalid or missing IPC session token"),
            Err(_) => IpcResponse::err(503, "audit unavailable"),
        });
    }
    let admits = !matches!(
        req.op,
        IpcOp::Status
            | IpcOp::MarkUntrusted { .. }
            | IpcOp::MarkSensitive { .. }
            | IpcOp::ObserveHookPostTool(_)
            | IpcOp::ScrubInfo
            | IpcOp::ScrubText { .. }
    );
    if admits && state.closing.load(Ordering::SeqCst) {
        const CLOSING: &str = "supervisor is shutting down";
        return match &req.op {
            IpcOp::ConsumeHookAdmission(ask) => refused_delivery(state, ask, 503, CLOSING),
            _ => Answer::Other(IpcResponse::err(503, CLOSING)),
        };
    }
    match req.op {
        IpcOp::ObserveHookSessionStart(start) => {
            observe_hook(state, move |hooks| hooks.session_start(&start)).await
        }
        IpcOp::ObserveHookRead(call) => {
            observe_hook(state, move |hooks| hooks.pre_tool(&call)).await
        }
        IpcOp::ObserveHookSkillShell(call) => {
            observe_hook(state, move |hooks| hooks.pre_skill_shell(&call)).await
        }
        IpcOp::ObserveHookPostTool(call) => {
            observe_hook(state, move |hooks| hooks.post_tool(&call)).await
        }
        IpcOp::ConsumeHookAdmission(ask) => {
            let worker = (Arc::clone(state), ask.clone());
            let decided = tokio::task::spawn_blocking(move || {
                let (state, ask) = worker;
                state.hooks().consume_admission(&ask)
            });
            match decided.await {
                Ok(reply) => Answer::HookSink(reply),
                Err(_) => refused_delivery(state, &ask, 500, "internal hook worker failure"),
            }
        }
        op => Answer::Other(process_ipc_op(op, state, link, approval).await),
    }
}

fn refused_delivery(
    state: &IpcState,
    ask: &HookSinkRequest,
    status: u16,
    reason: &'static str,
) -> Answer {
    let revision = state.taint.revision();
    Answer::HookSink(HookSinkReply::new(
        ask,
        revision,
        Some(refuse(status, reason)),
    ))
}

async fn process_ipc_op(
    op: IpcOp,
    state: &Arc<IpcState>,
    link: &UnixStream,
    approval: &mut Option<Approval>,
) -> IpcResponse {
    match op {
        IpcOp::Status => IpcResponse::ok_snapshot(state.taint.snapshot()),
        IpcOp::ScrubInfo | IpcOp::ScrubText { .. } if !is_own_user(link) => {
            IpcResponse::err(403, "this request is for the user of the session only")
        }
        IpcOp::ScrubInfo => IpcResponse {
            status: 200,
            scrub_overlap: Some(state.scrubber.as_ref().map_or(0, |r| r.segment_overlap()) as u64),
            ..IpcResponse::default()
        },
        IpcOp::ScrubText { text } => {
            let text = Zeroizing::new(text.0);
            let rules = state.scrubber.clone().unwrap_or_default();
            let found = tokio::task::spawn_blocking(move || rules.find_spans(text.as_bytes()));
            let Ok(spans) = found.await else {
                return IpcResponse::err(500, "internal scrub worker failure");
            };
            let redactions = spans.into_iter().map(|span| Redaction {
                start: span.start as u64,
                len: (span.end - span.start) as u64,
                secret: span.secret,
            });
            IpcResponse {
                status: 200,
                redactions: Some(redactions.collect()),
                ..IpcResponse::default()
            }
        }
        IpcOp::MarkUntrusted { surface, source } => {
            if source.trim().is_empty() {
                return IpcResponse::err(400, "source must not be empty");
            }
            let Some(_guard) = state.enter_unsealed() else {
                return IpcResponse::err(503, "the session has ended");
            };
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
            let Some(_guard) = state.enter_unsealed() else {
                return IpcResponse::err(503, "the session has ended");
            };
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
        IpcOp::CheckSink {
            action,
            argv,
            mcp_arguments,
            mcp_extra_params,
        } => {
            if state.sealed.load(Ordering::SeqCst) {
                return IpcResponse::err(503, "the session has ended");
            }
            let preview = match (mcp_arguments.as_deref(), mcp_extra_params.as_deref()) {
                (Some(args_json), extra_json) => {
                    let Some(expected_sha) = action.payload_sha256.as_deref() else {
                        return IpcResponse::err(
                            400,
                            "MCP arguments provided without payload_sha256",
                        );
                    };
                    match verify_mcp_payload_digest(expected_sha, args_json, extra_json) {
                        Ok((args_val, extra_map)) => Some(ApprovalPreview::from_verified_values(
                            &args_val,
                            extra_map.as_ref(),
                            state.scrubber.as_ref(),
                        )),
                        Err(reason) => return IpcResponse::err(400, reason),
                    }
                }
                (None, Some(_)) => {
                    return IpcResponse::err(400, "MCP extra params provided without arguments");
                }
                (None, None) => {
                    if action.surface == AuditSurface::Mcp
                        && matches!(action.kind, SinkKind::McpExternalWrite | SinkKind::McpExec)
                        && action.payload_sha256.is_some()
                    {
                        return IpcResponse::err(
                            400,
                            "MCP write check missing arguments for approval preview",
                        );
                    }
                    None
                }
            };
            let taint = Arc::clone(&state.taint);
            let gate = Arc::clone(&state.approval_gate);
            let action_clone = action.clone();
            let Ok(caller) = Caller::of(link) else {
                return IpcResponse::err(503, "the connection cannot be watched");
            };
            let waits = caller.waits();
            let enforced = tokio::task::spawn_blocking(move || {
                taint.enforce_sink_for_with_preview(
                    &action_clone,
                    gate.as_ref(),
                    preview.as_ref(),
                    &waits,
                )
            })
            .await;
            let Ok(enforced) = enforced else {
                return IpcResponse::err(500, "internal approval worker failure");
            };
            let record = enforced.record;

            match enforced.outcome {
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
                    if via_approval {
                        *approval = Some(Approval {
                            action,
                            action_sha256: action_sha256.clone(),
                            record,
                            cleared: enforced.cleared,
                        });
                    }
                    IpcResponse {
                        status: 200,
                        allowed: Some(true),
                        action_sha256: Some(action_sha256),
                        reason: None,
                        snapshot: Some(state.taint.snapshot()),
                        ..IpcResponse::default()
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
        IpcOp::ObserveHookSessionStart(_)
        | IpcOp::ObserveHookRead(_)
        | IpcOp::ObserveHookSkillShell(_)
        | IpcOp::ObserveHookPostTool(_)
        | IpcOp::ConsumeHookAdmission(_) => IpcResponse::err(500, "hook event was not dispatched"),
        IpcOp::ClearTaint { admin_nonce } => {
            let Some(_guard) = state.enter_unsealed() else {
                return IpcResponse::err(503, "the session has ended");
            };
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

fn is_own_user(link: &UnixStream) -> bool {
    let own = nix::unistd::geteuid().as_raw();
    link.peer_cred().is_ok_and(|peer| peer.uid() == own)
}

/// Handle a hook event off the async workers, because its records are synced to disk.
async fn observe_hook(
    state: &Arc<IpcState>,
    handle: impl FnOnce(HookObserver<'_>) -> std::result::Result<HookAck, HookRefusal> + Send + 'static,
) -> Answer {
    let state = Arc::clone(state);
    let handled = tokio::task::spawn_blocking(move || handle(state.hooks()));
    match handled.await {
        Ok(Ok(hook)) => Answer::Hook(HookReply { status: 200, hook }),
        Ok(Err(refusal)) => Answer::Other(IpcResponse::err(refusal.status, refusal.reason)),
        Err(_) => Answer::Other(IpcResponse::err(500, "internal hook worker failure")),
    }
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
        self.send(IpcOp::CheckSink {
            action,
            argv: None,
            mcp_arguments: None,
            mcp_extra_params: None,
        })
        .await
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
            mcp_arguments: None,
            mcp_extra_params: None,
        })
        .await
    }

    /// Check an MCP write or exec sink, sending the exact canonical JSON arguments whose
    /// SHA-256 matches `action.payload_sha256` so the terminal prompt can show a verified preview.
    pub async fn check_mcp_sink(
        &self,
        action: SinkAction,
        mcp_arguments: String,
        mcp_extra_params: Option<String>,
    ) -> Result<IpcResponse> {
        self.send(IpcOp::CheckSink {
            action,
            argv: None,
            mcp_arguments: Some(mcp_arguments),
            mcp_extra_params,
        })
        .await
    }

    pub async fn clear_taint(&self, admin_nonce: Option<String>) -> Result<IpcResponse> {
        self.send(IpcOp::ClearTaint { admin_nonce }).await
    }

    /// How far segments of a text must overlap when they are searched one by one, or zero if the
    /// session has no secrets.
    pub async fn scrub_info(&self) -> Result<usize> {
        let response = self.scrub_call(IpcOp::ScrubInfo).await?;
        let overlap = response.scrub_overlap.and_then(|n| usize::try_from(n).ok());
        overlap.ok_or_else(|| TaintLockError::Ipc("the scrub answer is incomplete".to_string()))
    }

    /// Ask the supervisor where `text` holds vaulted secrets. A long text goes in segments that
    /// overlap by `overlap` bytes, so matches can come twice.
    pub async fn scrub_text(&self, text: &str, overlap: usize) -> Result<Vec<SecretSpan>> {
        if overlap > SCRUB_SEGMENT_BYTES / 2 {
            return Err(TaintLockError::Ipc(
                "a secret of this session is too long for scrubbing in segments".to_string(),
            ));
        }
        let boundary = |mut at: usize| {
            while !text.is_char_boundary(at) {
                at -= 1;
            }
            at
        };
        let mut spans = Vec::new();
        let mut start = 0;
        loop {
            let end = boundary(text.len().min(start + SCRUB_SEGMENT_BYTES));
            let segment = PrivateText(text[start..end].to_string());
            let response = self.scrub_call(IpcOp::ScrubText { text: segment }).await?;
            let found = response
                .redactions
                .ok_or_else(|| TaintLockError::Ipc("the scrub answer is incomplete".to_string()))?;
            for hit in found {
                let place = usize::try_from(hit.start)
                    .ok()
                    .zip(usize::try_from(hit.len).ok());
                let place = place
                    .and_then(|(from, len)| Some((start + from, (start + from).checked_add(len)?)));
                match place {
                    Some((from, to)) if from < to && to <= end => spans.push(SecretSpan {
                        start: from,
                        end: to,
                        secret: hit.secret,
                    }),
                    _ => {
                        return Err(TaintLockError::Ipc(
                            "the scrub answer does not fit the text".to_string(),
                        ))
                    }
                }
            }
            if end == text.len() {
                return Ok(spans);
            }
            start = boundary(end - overlap);
        }
    }

    /// Send a scrub request, again if the connection was closed unanswered, within one time limit.
    async fn scrub_call(&self, op: IpcOp) -> Result<IpcResponse> {
        use std::io::ErrorKind::{BrokenPipe, ConnectionReset};
        let encoded = Zeroizing::new(self.encode(op)?);
        if encoded.len() > MAX_IPC_REQUEST_BYTES {
            return Err(TaintLockError::Ipc(
                "the scrub request is too long".to_string(),
            ));
        }
        let closed = || TaintLockError::Ipc("supervisor closed IPC socket without response".into());
        let call = async {
            for attempt in 0..=SCRUB_RETRIES {
                tokio::time::sleep(Duration::from_millis(50) * attempt).await;
                match self.exchange(&encoded).await {
                    Ok(Some(line)) => return Self::decode(&line),
                    Ok(None) => {}
                    Err(TaintLockError::Io { source, .. })
                        if matches!(source.kind(), BrokenPipe | ConnectionReset) => {}
                    Err(err) => return Err(err),
                }
            }
            Err(closed())
        };
        let response = tokio::time::timeout(SCRUB_LIMIT, call)
            .await
            .map_err(|_| TaintLockError::Ipc("the supervisor did not answer in time".into()))??;
        match response.status {
            200 => Ok(response),
            status => Err(TaintLockError::Ipc(format!(
                "the supervisor refused a scrub request (status {status})"
            ))),
        }
    }

    async fn send(&self, op: IpcOp) -> Result<IpcResponse> {
        let encoded = self.encode(op)?;
        let line = self.exchange(&encoded).await?.ok_or_else(|| {
            TaintLockError::Ipc("supervisor closed IPC socket without response".to_string())
        })?;
        Self::decode(&line)
    }

    fn encode(&self, op: IpcOp) -> Result<String> {
        let req = IpcRequest {
            token: self.token.clone(),
            op,
        };
        let mut encoded = serde_json::to_string(&req)
            .map_err(|err| TaintLockError::Ipc(format!("failed to encode IPC request: {}", err)))?;
        encoded.push('\n');
        Ok(encoded)
    }

    fn decode(line: &str) -> Result<IpcResponse> {
        serde_json::from_str(line)
            .map_err(|err| TaintLockError::Ipc(format!("invalid IPC response JSON: {}", err)))
    }

    /// Send one request line. `None` if the supervisor closed the connection without an answer.
    async fn exchange(&self, encoded: &str) -> Result<Option<String>> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .map_err(|err| TaintLockError::io(&self.socket_path, err))?;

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
        Ok((n > 0).then_some(resp_line))
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    use crate::config::{AuthMode, Config};
    use crate::taint::{NonInteractiveDenyGate, SinkKind};

    fn state(dir: &Path) -> Arc<IpcState> {
        let cfg = Config::from_yaml_str(&Config::starter_yaml(AuthMode::ApiKey)).unwrap();
        let log = AuditLogger::open(dir.join("audit")).unwrap();
        let cutoff = log.cutoff();
        Arc::new(IpcState {
            client_token: Zeroizing::new("fixture".into()),
            taint: Arc::new(TaintEngine::new(&cfg).unwrap()),
            approval_gate: Arc::new(NonInteractiveDenyGate),
            audit: Some(Arc::new(Mutex::new(log))),
            scrubber: None,
            token_rules: None,
            scrubbing: AtomicUsize::new(0),
            session_id: "fixture".into(),
            closing: AtomicBool::new(false),
            lifecycle: Mutex::new(false),
            sealed: AtomicBool::new(false),
            cutoff,
            cut_off: AtomicUsize::new(0),
        })
    }

    async fn ask(state: &Arc<IpcState>, token: &str, op: IpcOp) -> IpcResponse {
        let token = token.to_string();
        let (link, _peer) = UnixStream::pair().unwrap();
        match answer(IpcRequest { token, op }, state, &link, &mut None).await {
            Answer::Other(response) => response,
            other => panic!("not a plain request: {other:?}"),
        }
    }

    fn push() -> IpcOp {
        IpcOp::CheckSink {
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
            mcp_arguments: None,
            mcp_extra_params: None,
        }
    }

    #[tokio::test]
    async fn missing_log_denies_clean_sink() {
        let dir = tempfile::tempdir().unwrap();
        let state = state(dir.path());
        assert_eq!(ask(&state, "fixture", push()).await.allowed, Some(true));
        fs::remove_file(dir.path().join("audit")).unwrap();
        let denied = ask(&state, "fixture", push()).await;
        assert_eq!(denied.status, 503);
        assert_eq!(denied.allowed, Some(false));
    }

    #[tokio::test]
    async fn any_failed_record_closes_the_gates_at_once() {
        let mark = |surface| IpcOp::MarkUntrusted {
            surface,
            source: "fixture".into(),
        };
        for (token, op) in [
            ("wrong", IpcOp::Status),
            ("fixture", mark(AuditSurface::Mcp)),
            (
                "fixture",
                IpcOp::MarkSensitive {
                    surface: AuditSurface::Mcp,
                    source: "fixture".into(),
                },
            ),
            ("fixture", push()),
            ("fixture", IpcOp::ClearTaint { admin_nonce: None }),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let state = state(dir.path());
            fs::remove_file(dir.path().join("audit")).unwrap();
            assert_eq!(ask(&state, token, op.clone()).await.status, 503, "{op:?}");
            assert_eq!(
                state.taint.gate_closure(),
                Some(GateClosure::AuditFailed),
                "{op:?}"
            );
        }
    }

    #[tokio::test]
    async fn m10_scrubbing_goes_on_while_the_server_closes_and_leaves_no_record() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = state(dir.path());
        let rules = Arc::new(ScrubRuleSet::from_secrets([("KEY", "fixture-value")]));
        Arc::get_mut(&mut state).unwrap().scrubber = Some(rules);
        state.closing.store(true, Ordering::SeqCst);
        let text = PrivateText("a fixture-value b".into());
        assert_eq!(format!("{text:?}"), "PrivateText(17 bytes)");
        let op = IpcOp::ScrubText { text };
        let found = ask(&state, "fixture", op.clone()).await.redactions.unwrap();
        assert_eq!((found[0].start, found[0].len), (2, 13));
        assert!(ask(&state, "fixture", IpcOp::ScrubInfo).await.scrub_overlap > Some(0));
        assert_eq!(fs::read(dir.path().join("audit")).unwrap(), b"");
        // The token is still asked for.
        assert_ne!(ask(&state, "wrong", op).await.status, 200);
    }

    #[tokio::test]
    async fn a_hold_with_a_credential_is_refused_and_not_stored() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = state(dir.path());
        let inner = Arc::get_mut(&mut state).unwrap();
        let secrets = ScrubRuleSet::from_secrets([("KEY", "fixture-value")]);
        inner.scrubber = Some(Arc::new(secrets));
        let token = format!("tlk_phantom_{}", "0".repeat(40));
        let IpcOp::CheckSink { action, .. } = push() else {
            unreachable!()
        };
        let argv = |text: &str| vec!["gh".to_string(), format!("--body={text}")];
        // Without the tokens of a vault session nothing is searched.
        assert!(!state.holds_credential(&action, Some(&argv("fixture-value"))));
        let rules = ScrubRuleSet::from_tokens([("KEY", token.as_str())]);
        Arc::get_mut(&mut state).unwrap().token_rules = Some(Arc::new(rules));
        assert!(!state.holds_credential(&action, Some(&argv("plain"))));
        for text in ["fixture-value", &token] {
            assert!(state.holds_credential(&action, Some(&argv(text))));
            let summary = format!("gh {text}");
            let action = SinkAction {
                summary,
                ..action.clone()
            };
            assert!(state.holds_credential(&action, None));
        }
    }

    #[tokio::test]
    async fn a_closing_server_records_marks_and_admits_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let state = state(dir.path());
        state.closing.store(true, Ordering::SeqCst);
        assert_eq!(ask(&state, "fixture", push()).await.status, 503);
        let IpcOp::CheckSink { action, .. } = push() else {
            unreachable!()
        };
        let delivery = HookSinkRequest {
            request_id: "0123456789abcdef0123456789abcdef".into(),
            session_id: "fixture".into(),
            event_ref: "hook_0123456789abcdef".into(),
            expected_revision: 0,
            action,
            body_digest: "00".repeat(32),
        };
        let request = IpcRequest {
            token: "fixture".into(),
            op: IpcOp::ConsumeHookAdmission(delivery.clone()),
        };
        let (link, _peer) = UnixStream::pair().unwrap();
        let Answer::HookSink(refused) = answer(request, &state, &link, &mut None).await else {
            panic!("a delivery is answered in its own shape");
        };
        assert_eq!((refused.status, refused.hook_sink.allow), (503, false));
        assert_eq!(refused.hook_sink.request_id, delivery.request_id);
        let mark = IpcOp::MarkUntrusted {
            surface: AuditSurface::Mcp,
            source: "fixture".into(),
        };
        assert_eq!(ask(&state, "fixture", mark.clone()).await.status, 200);

        state.seal();
        let log = fs::read(dir.path().join("audit")).unwrap();
        let before_rev = state.taint.revision();
        let before = state.taint.snapshot();
        let sensitive = IpcOp::MarkSensitive {
            surface: AuditSurface::Mcp,
            source: "secret-fixture".into(),
        };
        assert_eq!(ask(&state, "fixture", mark).await.status, 503);
        assert_eq!(ask(&state, "fixture", sensitive).await.status, 503);
        assert_eq!(fs::read(dir.path().join("audit")).unwrap(), log);
        assert_eq!(state.taint.revision(), before_rev);
        assert_eq!(state.taint.snapshot().sources, before.sources);
        assert_eq!(state.taint.gate_closure(), None, "nothing failed");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pending_approval_that_finishes_after_shutdown_cannot_mutate_sealed_state() {
        use crate::taint::{ApprovalDecision, ApprovalGate, TaintSnapshot};
        use std::sync::mpsc;

        struct BlockingClearGate {
            entered: Mutex<Option<mpsc::Sender<()>>>,
            release: Mutex<mpsc::Receiver<()>>,
            finished: Mutex<Option<mpsc::Sender<()>>>,
        }

        impl ApprovalGate for BlockingClearGate {
            fn request_approval(
                &self,
                _action: &SinkAction,
                _action_sha256: &str,
                _snapshot: &TaintSnapshot,
            ) -> ApprovalDecision {
                if let Some(tx) = self.entered.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let _ = self
                    .release
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(8));
                if let Some(tx) = self.finished.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                ApprovalDecision::ClearTaintAndAllow
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let audit_path = dir.path().join("audit.jsonl");
        let sock_path = dir.path().join("ipc.sock");
        let cfg = Config::from_yaml_str(&Config::starter_yaml(AuthMode::ApiKey)).unwrap();
        let taint = Arc::new(TaintEngine::new(&cfg).unwrap());
        let audit = Arc::new(Mutex::new(AuditLogger::open(&audit_path).unwrap()));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (finished_tx, finished_rx) = mpsc::channel();
        let gate: Arc<dyn ApprovalGate> = Arc::new(BlockingClearGate {
            entered: Mutex::new(Some(entered_tx)),
            release: Mutex::new(release_rx),
            finished: Mutex::new(Some(finished_tx)),
        });

        let handle = IpcServer::start(
            &sock_path,
            Arc::clone(&taint),
            gate,
            Some(Arc::clone(&audit)),
            "fixture",
        )
        .await
        .unwrap();
        let client = IpcClient::new(sock_path.clone(), handle.client_token());
        let marked = client
            .send(IpcOp::MarkUntrusted {
                surface: AuditSurface::Mcp,
                source: "fixture".into(),
            })
            .await
            .unwrap();
        assert_eq!(marked.status, 200);

        let pending_client = IpcClient::new(sock_path, handle.client_token());
        let client_task = tokio::spawn(async move { pending_client.send(push()).await });
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("approval callback should start");

        let cut_off = handle.shutdown().await;
        assert_eq!(cut_off, 1);
        let rev_after_seal = taint.revision();
        let snap_after_seal = taint.snapshot();
        let closure_after_seal = taint.gate_closure();
        let log_after_seal = fs::read(&audit_path).unwrap();

        let _ = release_tx.send(());
        finished_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("blocking callback should finish");
        // Let the detached blocking closure complete enforce_sink_recorded after returning.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = client_task.await;

        assert_eq!(taint.revision(), rev_after_seal);
        assert_eq!(taint.snapshot(), snap_after_seal);
        assert_eq!(taint.gate_closure(), closure_after_seal);
        assert_eq!(fs::read(&audit_path).unwrap(), log_after_seal);
    }
}
