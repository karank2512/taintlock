use std::collections::BTreeSet;
use std::fmt;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::audit::AuditSurface;
use crate::config::{Config, McpServerConfig, TaintSinkAction, UntrustedSinkPolicy};
use crate::error::{Result, TaintLockError};
use crate::hook_policy::{HookLedger, HookStatus, HookVendor};
use crate::lockfile::{canonical_json_string, sha256_hex};
use crate::mcp_preview::{is_approval_escaped_char, ApprovalPreview};
use crate::timeutil::now_utc_rfc3339;

/// Identifier of the pre-human decision rules, recorded at session start so a log names the
/// evaluator that produced it. Change it whenever `evaluate_sink_policy` changes meaning.
pub const EVALUATOR_VERSION: &str = "taintlock.eval.v1";

/// Rule named when a sink is refused because the session's gates are closed. It is not an
/// evaluator rule: no policy produces it and replay does not compare it.
pub const GATES_CLOSED_RULE: &str = "gates_closed";

/// A person allowed a sink after the caller that asked had gone. Nothing was allowed or cleared.
pub const LATE_APPROVAL_EVENT: &str = "taint_sink_approval_late";

/// Follows an approval whose answer could not be written to the caller. The approval had no effect,
/// and taint that was cleared with it is raised again.
pub const UNDELIVERED_APPROVAL_EVENT: &str = "taint_sink_approval_undelivered";

/// Why every sink of a session is refused, whatever its taint state or policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateClosure {
    /// Hooks are required and no session start receipt has arrived yet.
    AwaitingSessionStart,
    SessionStartMissing,
    AuditFailed,
    OrphanCompletion,
    HookConfigChanged,
    UnsandboxedShell,
}

impl GateClosure {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AwaitingSessionStart => "no hook session start receipt yet",
            Self::SessionStartMissing => "no hook session start receipt before the deadline",
            Self::AuditFailed => "an audit record could not be written",
            Self::OrphanCompletion => "a tool completed without an admitted hook call",
            Self::HookConfigChanged => "the hook configuration changed during the session",
            Self::UnsandboxedShell => "a shell call reported that it ran outside the sandbox",
        }
    }

    /// The fixed text of a closure, if `text` is exactly one. Lets a reader of the audit log
    /// recognise a closure without copying a recorded reason. List every variant here.
    pub(crate) fn known_reason(text: &str) -> Option<&'static str> {
        [
            Self::AwaitingSessionStart,
            Self::SessionStartMissing,
            Self::AuditFailed,
            Self::OrphanCompletion,
            Self::HookConfigChanged,
            Self::UnsandboxedShell,
        ]
        .into_iter()
        .map(Self::as_str)
        .find(|known| *known == text)
    }

    /// Whether the session is invalidated. Only waiting for the first receipt can end.
    pub fn is_final(self) -> bool {
        self != Self::AwaitingSessionStart
    }
}

/// Provenance entry recording why a session taint label was raised.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaintEventRecord {
    pub label: String,
    pub surface: AuditSurface,
    pub source: String,
    pub timestamp: String,
}

/// Immutable point-in-time snapshot of the dual-label session taint state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaintSnapshot {
    pub clean: bool,
    pub untrusted_read: bool,
    pub sensitive_read: bool,
    pub sources: Vec<TaintEventRecord>,
}

impl TaintSnapshot {
    /// The most recent source that raised `UNTRUSTED_READ`, the label that gates a sink. A
    /// later sensitive read is recorded in the same list and must not stand in for it.
    pub fn last_untrusted_source(&self) -> Option<&str> {
        let raised = |s: &&TaintEventRecord| s.label == "UNTRUSTED_READ";
        let last = self.sources.iter().rev().find(raised)?;
        Some(&last.source)
    }

    /// The most recent source that raised `SENSITIVE_READ`.
    pub fn last_sensitive_source(&self) -> Option<&str> {
        let raised = |s: &&TaintEventRecord| s.label == "SENSITIVE_READ";
        let last = self.sources.iter().rev().find(raised)?;
        Some(&last.source)
    }
}

/// Classification of an action sink evaluated by the cross-surface taint engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkKind {
    Local,
    ExternalHttpWrite,
    McpExternalWrite,
    McpExec,
    ShellNetworkWrite,
}

/// Concrete sink action submitted by the HTTP proxy, MCP proxy, or shell shim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SinkAction {
    pub surface: AuditSurface,
    pub kind: SinkKind,
    pub target: String,
    pub method: String,
    pub path: String,
    pub summary: String,
    #[serde(default)]
    pub payload_sha256: Option<String>,
}

impl SinkAction {
    /// Deterministic canonical SHA-256 hash over all fields of this sink action,
    /// displayed in out-of-band human prompts and recorded in audit logs.
    pub fn action_sha256(&self) -> String {
        let mut obj = Map::new();
        obj.insert(
            "kind".to_string(),
            serde_json::to_value(self.kind).unwrap_or(Value::Null),
        );
        obj.insert("method".to_string(), Value::String(self.method.clone()));
        obj.insert("path".to_string(), Value::String(self.path.clone()));
        obj.insert(
            "payload_sha256".to_string(),
            match &self.payload_sha256 {
                Some(h) => Value::String(h.clone()),
                None => Value::Null,
            },
        );
        obj.insert("summary".to_string(), Value::String(self.summary.clone()));
        obj.insert(
            "surface".to_string(),
            serde_json::to_value(self.surface).unwrap_or(Value::Null),
        );
        obj.insert("target".to_string(), Value::String(self.target.clone()));

        let canonical = canonical_json_string(&Value::Object(obj)).unwrap_or_default();
        sha256_hex(canonical.as_bytes())
    }
}

/// Result of policy evaluation prior to human prompting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SinkEvaluation {
    Allow {
        action_sha256: String,
    },
    Prompt {
        action_sha256: String,
        reason: String,
    },
    Deny {
        action_sha256: String,
        reason: String,
    },
}

/// Policy verdict reached before any human or approval gate is consulted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreHumanVerdict {
    Allow,
    Prompt,
    Deny,
}

impl PreHumanVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Prompt => "prompt",
            Self::Deny => "deny",
        }
    }
}

/// The policy inputs `evaluate_sink_policy` may read.
#[derive(Debug, Clone, Copy)]
pub struct SinkPolicyView<'a> {
    pub sink_policy: &'a UntrustedSinkPolicy,
    pub llm_hosts: &'a BTreeSet<String>,
}

/// The session labels `evaluate_sink_policy` may read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TaintFlags {
    pub untrusted_read: bool,
    /// Recorded for completeness; no rule in `taintlock.eval.v1` depends on it.
    pub sensitive_read: bool,
}

/// Verdict plus the stable identifier of the rule that produced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyDecision {
    pub verdict: PreHumanVerdict,
    pub rule_id: &'static str,
}

/// Decide a sink from policy, session labels and the action alone. No lock, clock, random
/// source, I/O or approval gate, so the runtime and an offline replay share one rule set.
pub fn evaluate_sink_policy(
    policy: SinkPolicyView<'_>,
    flags: TaintFlags,
    kind: SinkKind,
    target: &str,
) -> PolicyDecision {
    let allow = |rule_id| PolicyDecision {
        verdict: PreHumanVerdict::Allow,
        rule_id,
    };
    let configured = match kind {
        // Tier 0: local workspace actions and allowlisted LLM endpoints stay frictionless.
        SinkKind::Local => return allow("tier0_local"),
        SinkKind::ExternalHttpWrite if policy.llm_hosts.contains(target) => {
            return allow("tier0_llm_host")
        }
        SinkKind::ExternalHttpWrite => policy.sink_policy.external_write,
        SinkKind::McpExternalWrite => policy.sink_policy.mcp_external_write,
        SinkKind::McpExec => policy.sink_policy.mcp_exec,
        SinkKind::ShellNetworkWrite => policy.sink_policy.shell_network_write,
    };
    if !flags.untrusted_read {
        return allow("clean_session_allow");
    }
    match configured {
        TaintSinkAction::Deny => PolicyDecision {
            verdict: PreHumanVerdict::Deny,
            rule_id: "untrusted_sink_deny",
        },
        TaintSinkAction::Prompt => PolicyDecision {
            verdict: PreHumanVerdict::Prompt,
            rule_id: "untrusted_sink_prompt",
        },
    }
}

/// What the evaluator saw and decided for one sink, before any human outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SinkDecisionRecord {
    pub sink_kind: SinkKind,
    pub decision: PolicyDecision,
    pub flags: TaintFlags,
    /// Taint state revision the decision was made against.
    pub taint_state_seq: u64,
    /// Revision after a human cleared taint as part of this decision, if they did.
    pub cleared_state_seq: Option<u64>,
    /// The approval a human gave after the caller had gone. It had no effect.
    pub late_approval: Option<ApprovalDecision>,
}

impl SinkDecisionRecord {
    /// The audit event for a refusal of this sink.
    pub fn refusal_event(&self) -> &'static str {
        match self.late_approval {
            Some(_) => LATE_APPROVAL_EVENT,
            None => "taint_sink_denied",
        }
    }

    /// Add the replay fields to an audit `details` object, leaving existing keys alone.
    pub fn annotate(&self, mut details: Value) -> Value {
        if let Some(obj) = details.as_object_mut() {
            for (key, value) in [
                (
                    "pre_human_verdict",
                    Value::from(self.decision.verdict.as_str()),
                ),
                (
                    "sink_kind",
                    serde_json::to_value(self.sink_kind).unwrap_or(Value::Null),
                ),
                ("policy_rule", Value::from(self.decision.rule_id)),
                ("taint_state_seq", Value::from(self.taint_state_seq)),
            ] {
                obj.entry(key).or_insert(value);
            }
            if let Some(answer) = self.late_approval {
                obj.entry("human_answer")
                    .or_insert(Value::from(answer.as_str()));
            }
        }
        details
    }
}

/// Human decision returned by an out-of-band approval gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalDecision {
    AllowOnce,
    Deny,
    ClearTaintAndAllow,
    /// Refuse in-session and ask the IPC layer to persist a SIMULATED pending record
    /// (`--non-interactive hold`). Never allows the action in-session.
    Hold,
}

impl ApprovalDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AllowOnce => "allow_once",
            Self::Deny => "deny",
            Self::ClearTaintAndAllow => "clear_taint_and_allow",
            Self::Hold => "hold",
        }
    }

    fn allows(self) -> bool {
        matches!(self, Self::AllowOnce | Self::ClearTaintAndAllow)
    }
}

/// Final enforcement outcome after evaluating policy and (if required) invoking the approval gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SinkEnforcementOutcome {
    Allowed {
        via_approval: bool,
        cleared_taint: bool,
        action_sha256: String,
    },
    Denied {
        action_sha256: String,
        reason: String,
    },
    /// Refused in-session; the caller may persist a pending record. Any surface that cannot
    /// persist one must treat this exactly like `Denied`.
    Held {
        action_sha256: String,
        reason: String,
    },
}

/// An enforced sink, with what is needed to take a cleared state back.
pub(crate) struct EnforcedSink {
    pub record: SinkDecisionRecord,
    pub outcome: SinkEnforcementOutcome,
    /// The labels that a human cleared with this decision.
    pub cleared: Option<TaintSnapshot>,
}

/// Out-of-band approval gate invoked when a tainted Tier 1 sink policy is `prompt`.
pub trait ApprovalGate: Send + Sync {
    fn request_approval(
        &self,
        action: &SinkAction,
        action_sha256: &str,
        snapshot: &TaintSnapshot,
    ) -> ApprovalDecision;

    /// Request approval with an optional ephemeral preview (for example, MCP write arguments).
    /// Gates that do not display previews inherit `request_approval`.
    fn request_approval_with_preview(
        &self,
        action: &SinkAction,
        action_sha256: &str,
        snapshot: &TaintSnapshot,
        preview: Option<&ApprovalPreview>,
    ) -> ApprovalDecision {
        let _ = preview;
        self.request_approval(action, action_sha256, snapshot)
    }

    /// Pending store used when this gate returns `ApprovalDecision::Hold`.
    fn pending_hold(&self) -> Option<&crate::pending::PendingHoldGate> {
        None
    }
}

/// Fail-closed gate for CI and `--non-interactive=deny` execution.
#[derive(Debug, Default, Clone, Copy)]
pub struct NonInteractiveDenyGate;

impl ApprovalGate for NonInteractiveDenyGate {
    fn request_approval(
        &self,
        _action: &SinkAction,
        _action_sha256: &str,
        _snapshot: &TaintSnapshot,
    ) -> ApprovalDecision {
        ApprovalDecision::Deny
    }
}

/// Interactive out-of-band approval gate talking directly to `/dev/tty` so confined
/// child stdin/stdout pipes cannot forge or suppress human confirmation.
#[derive(Debug, Default, Clone, Copy)]
pub struct TtyApprovalGate;

impl ApprovalGate for TtyApprovalGate {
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
        let Ok(tty_read) = OpenOptions::new().read(true).open("/dev/tty") else {
            return ApprovalDecision::Deny;
        };
        let Ok(mut tty_write) = OpenOptions::new().write(true).open("/dev/tty") else {
            return ApprovalDecision::Deny;
        };
        let mut reader = BufReader::new(tty_read);
        prompt_approval_with_preview_on_streams(
            &mut reader,
            &mut tty_write,
            action,
            action_sha256,
            snapshot,
            preview,
        )
    }
}

pub(crate) fn approval_display_text(source: &str) -> Option<String> {
    const MAX_CHARS: usize = 512;
    let mut out = String::new();
    for (i, c) in source.chars().enumerate() {
        if i >= MAX_CHARS {
            return None;
        }
        if is_approval_escaped_char(c) {
            out.push_str(&c.escape_unicode().to_string());
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// Format an out-of-band human confirmation prompt displaying the exact action diff
/// and SHA-256 action hash, and parse `[a]llow once`, `[d]eny`, or `[c]lear taint`.
/// Fails closed to `ApprovalDecision::Deny` on EOF, I/O error, or unrecognized input.
pub fn prompt_approval_on_streams<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    action: &SinkAction,
    action_sha256: &str,
    snapshot: &TaintSnapshot,
) -> ApprovalDecision {
    prompt_approval_with_preview_on_streams(reader, writer, action, action_sha256, snapshot, None)
}

/// Format an out-of-band human confirmation prompt, optionally including an escaped and
/// secret-masked preview of MCP arguments with interactive `[v]iew full` support.
/// Fails closed to `ApprovalDecision::Deny` on EOF, I/O error, or unrecognized input.
pub fn prompt_approval_with_preview_on_streams<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    action: &SinkAction,
    action_sha256: &str,
    snapshot: &TaintSnapshot,
    preview: Option<&ApprovalPreview>,
) -> ApprovalDecision {
    const MAX_VIEW_REQUESTS: usize = 16;

    let mut labels = Vec::new();
    if snapshot.untrusted_read {
        labels.push("UNTRUSTED_READ");
    }
    if snapshot.sensitive_read {
        labels.push("SENSITIVE_READ");
    }
    let label_str = if labels.is_empty() {
        "CLEAN".to_string()
    } else {
        labels.join(", ")
    };

    let source = snapshot
        .last_untrusted_source()
        .or(snapshot.sources.last().map(|s| s.source.as_str()))
        .unwrap_or("unknown");

    let Some(fields) = [
        source,
        &action.method,
        &action.target,
        &action.path,
        &action.summary,
        action_sha256,
    ]
    .into_iter()
    .map(approval_display_text)
    .collect::<Option<Vec<_>>>() else {
        let _ = writer.write_all(b"Approval denied: a field is too long to present for review.\n");
        return ApprovalDecision::Deny;
    };

    let [source, method, target, path, summary, digest] = fields.as_slice() else {
        return ApprovalDecision::Deny;
    };

    let preview_section = preview
        .map(ApprovalPreview::render_summary)
        .unwrap_or_default();
    let has_hidden = preview.is_some_and(ApprovalPreview::has_hidden_values);
    let decision_line = if has_hidden {
        "decision ([a]llow once / [d]eny / [c]lear taint / [v]iew full): "
    } else {
        "decision ([a]llow once / [d]eny / [c]lear taint): "
    };

    let prompt = format!(
        "\n[TAINTLOCK APPROVAL REQUIRED]\n\
         taint_state:   {}\n\
         taint_source:  {}\n\
         action:        {} {} {}\n\
         summary:       {}\n\
         action_sha256: {}\n\
         {}{}",
        label_str, source, method, target, path, summary, digest, preview_section, decision_line
    );

    if writer.write_all(prompt.as_bytes()).is_err() || writer.flush().is_err() {
        return ApprovalDecision::Deny;
    }

    let mut views = 0usize;
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return ApprovalDecision::Deny,
            Ok(_) => {
                let trimmed = line.trim();
                let lower = trimmed.to_ascii_lowercase();
                match lower.as_str() {
                    "a" | "allow" => return ApprovalDecision::AllowOnce,
                    "c" | "clear" => return ApprovalDecision::ClearTaintAndAllow,
                    "d" | "deny" => return ApprovalDecision::Deny,
                    _ => {
                        if let Some(prev) = preview {
                            let view_target = if lower == "v" || lower == "view" {
                                Some(None)
                            } else if let Some(rest) = trimmed
                                .strip_prefix("v ")
                                .or_else(|| trimmed.strip_prefix("V "))
                            {
                                Some(Some(rest.trim()))
                            } else if lower.starts_with("view ") {
                                Some(Some(trimmed[5..].trim()))
                            } else {
                                None
                            };
                            if let Some(target_arg) = view_target {
                                if views >= MAX_VIEW_REQUESTS {
                                    return ApprovalDecision::Deny;
                                }
                                views += 1;
                                let target_opt = target_arg.filter(|s| !s.is_empty());
                                let full_text = prev.render_full(target_opt);
                                if writer.write_all(full_text.as_bytes()).is_err()
                                    || writer.write_all(decision_line.as_bytes()).is_err()
                                    || writer.flush().is_err()
                                {
                                    return ApprovalDecision::Deny;
                                }
                                continue;
                            }
                        }
                        return ApprovalDecision::Deny;
                    }
                }
            }
        }
    }
}

#[derive(Default)]
struct TaintState {
    /// Incremented by every mark and clear so records from different surfaces can be ordered.
    seq: u64,
    untrusted_read: bool,
    sensitive_read: bool,
    sources: Vec<TaintEventRecord>,
    closure: Option<GateClosure>,
    /// When waiting for the first session start receipt ends.
    start_deadline: Option<Instant>,
    /// Finalized at shutdown: no later mark, clear or approval may mutate state.
    sealed: bool,
}

impl TaintState {
    /// The closure in force now. A passed start deadline counts from that moment, whether or not
    /// anything polled since, so no receipt can slip in between two polls.
    fn current_closure(&mut self) -> Option<GateClosure> {
        if self.closure == Some(GateClosure::AwaitingSessionStart)
            && self.start_deadline.is_some_and(|at| Instant::now() >= at)
        {
            self.closure = Some(GateClosure::SessionStartMissing);
        }
        self.closure
    }
}

/// Thread-safe cross-surface session taint state machine shared across the TLS proxy,
/// MCP stdio proxy (via UDS IPC), and shell shims.
pub struct TaintEngine {
    state: Mutex<TaintState>,
    sink_policy: UntrustedSinkPolicy,
    llm_hosts: BTreeSet<String>,
    trusted_read_hosts: BTreeSet<String>,
    admin_nonce: Zeroizing<String>,
    mcp_servers: Vec<McpServerConfig>,
    policy_sha256: String,
    hooks: Mutex<HookLedger>,
    compose_shell: AtomicBool,
}

impl fmt::Debug for TaintEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TaintEngine")
            .field("snapshot", &self.snapshot())
            .field("admin_nonce", &"<redacted>")
            .finish()
    }
}

impl TaintEngine {
    pub fn new(cfg: &Config) -> Result<Self> {
        let admin_nonce = mint_random_hex_token(32)?;
        Ok(Self {
            state: Mutex::new(TaintState::default()),
            sink_policy: cfg.taint.on_untrusted_read.clone(),
            llm_hosts: cfg.egress.llm_hosts.iter().cloned().collect(),
            trusted_read_hosts: cfg.taint.trusted_read_hosts.iter().cloned().collect(),
            admin_nonce,
            mcp_servers: cfg.mcp_servers.clone(),
            policy_sha256: cfg.decision_policy_sha256()?,
            hooks: Mutex::new(HookLedger::default()),
            compose_shell: AtomicBool::new(false),
        })
    }

    /// Require vendor hooks for this session. Every sink stays refused until the vendor's
    /// session start receipt arrives.
    pub fn require_hooks(&self, vendor: HookVendor) {
        self.hook_ledger().require(vendor);
        self.lock_state().closure = Some(GateClosure::AwaitingSessionStart);
    }

    /// Give up on the first session start receipt at `at`. The clock is monotonic.
    pub fn set_hook_start_deadline(&self, at: Instant) {
        self.lock_state().start_deadline = Some(at);
    }

    /// Refuse every sink from now on. The first lasting reason is kept, and nothing reopens the
    /// gates: neither clearing taint nor an approval.
    pub fn close_gates(&self, reason: GateClosure) {
        let mut guard = self.lock_state();
        if !guard.current_closure().is_some_and(GateClosure::is_final) {
            guard.closure = Some(reason);
        }
    }

    pub fn gate_closure(&self) -> Option<GateClosure> {
        self.lock_state().current_closure()
    }

    /// Open the gates for a session start receipt. The deadline is checked under the same lock,
    /// so a receipt is either in time or refused.
    pub(crate) fn open_after_session_start(&self) -> std::result::Result<(), GateClosure> {
        let mut guard = self.lock_state();
        match guard.current_closure() {
            Some(closure) if closure.is_final() => Err(closure),
            _ => {
                guard.closure = None;
                Ok(())
            }
        }
    }

    /// Revision and `UNTRUSTED_READ`, unless the session is invalidated. All of it is read under
    /// one lock, so an answer built from it was true at one instant.
    pub(crate) fn admission(&self) -> std::result::Result<(u64, bool), GateClosure> {
        let mut guard = self.lock_state();
        match guard.current_closure() {
            Some(closure) if closure.is_final() => Err(closure),
            _ => Ok((guard.seq, guard.untrusted_read)),
        }
    }

    pub fn hook_status(&self) -> HookStatus {
        self.hook_ledger().status()
    }

    /// Refuse every further hook event and return the final state of the calls. An event being
    /// handled finishes first, so its records are complete and counted.
    pub fn seal_hooks(&self) -> HookStatus {
        self.hook_ledger().seal()
    }

    /// Seal the in-memory taint state so no post-shutdown worker or approval can mutate it.
    pub fn seal_state(&self) {
        self.lock_state().sealed = true;
    }

    pub(crate) fn hook_ledger(&self) -> MutexGuard<'_, HookLedger> {
        self.hooks.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The session runs in compose mode: the vendor's sandbox confines every shell call, and its
    /// network is decided where it leaves the box. Called once, before the session starts.
    pub fn enable_compose_shell(&self) {
        self.compose_shell.store(true, Ordering::SeqCst);
    }

    pub(crate) fn compose_shell(&self) -> bool {
        self.compose_shell.load(Ordering::SeqCst)
    }

    /// Whether a shell call of the agent is refused before it runs, because the policy denies the
    /// shell and nothing else confines it. Its command is unknown, so all of them are.
    pub(crate) fn denies_shell(&self) -> bool {
        !self.compose_shell() && self.sink_policy.shell_network_write == TaintSinkAction::Deny
    }

    pub(crate) fn mcp_servers(&self) -> &[McpServerConfig] {
        &self.mcp_servers
    }

    pub(crate) fn policy_sha256(&self) -> &str {
        &self.policy_sha256
    }

    pub fn is_untrusted(&self) -> bool {
        self.lock_state().untrusted_read
    }

    /// Current taint state revision.
    pub fn revision(&self) -> u64 {
        self.lock_state().seq
    }

    fn lock_state(&self) -> MutexGuard<'_, TaintState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Supervisor-only admin nonce required to clear taint over IPC.
    /// Must never be passed into confined child process environments.
    pub fn admin_nonce(&self) -> &str {
        self.admin_nonce.as_str()
    }

    pub fn is_llm_host(&self, host: &str) -> bool {
        self.llm_hosts.contains(host)
    }

    pub fn is_trusted_read_host(&self, host: &str) -> bool {
        self.trusted_read_hosts.contains(host) || self.llm_hosts.contains(host)
    }

    pub fn snapshot(&self) -> TaintSnapshot {
        let guard = self.lock_state();
        TaintSnapshot {
            clean: !guard.untrusted_read && !guard.sensitive_read,
            untrusted_read: guard.untrusted_read,
            sensitive_read: guard.sensitive_read,
            sources: guard.sources.clone(),
        }
    }

    /// Raise `UNTRUSTED_READ` and return the resulting taint state revision.
    pub fn mark_untrusted_read(&self, surface: AuditSurface, source: impl Into<String>) -> u64 {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.sealed {
            return guard.seq;
        }
        guard.seq += 1;
        guard.untrusted_read = true;
        guard.sources.push(TaintEventRecord {
            label: "UNTRUSTED_READ".to_string(),
            surface,
            source: source.into(),
            timestamp: now_utc_rfc3339(),
        });
        guard.seq
    }

    /// Raise `SENSITIVE_READ` and return the resulting taint state revision.
    pub fn mark_sensitive_read(&self, surface: AuditSurface, source: impl Into<String>) -> u64 {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.sealed {
            return guard.seq;
        }
        guard.seq += 1;
        guard.sensitive_read = true;
        guard.sources.push(TaintEventRecord {
            label: "SENSITIVE_READ".to_string(),
            surface,
            source: source.into(),
            timestamp: now_utc_rfc3339(),
        });
        guard.seq
    }

    /// Clear session taint only if `provided_nonce` matches the supervisor-only admin nonce
    /// in constant time. Rejects missing, empty, or mismatched nonces.
    /// Returns the resulting taint state revision.
    pub fn clear_taint_with_nonce(&self, provided_nonce: &str) -> std::result::Result<u64, String> {
        if provided_nonce.is_empty()
            || !constant_time_eq(provided_nonce.as_bytes(), self.admin_nonce.as_bytes())
        {
            return Err("unauthorized taint clear: invalid or missing admin nonce".to_string());
        }
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.sealed {
            return Err("the session has ended".to_string());
        }
        guard.seq += 1;
        guard.untrusted_read = false;
        guard.sensitive_read = false;
        guard.sources.clear();
        Ok(guard.seq)
    }

    /// Supervisor-internal clear used by the out-of-band `/dev/tty` human approval gate.
    /// Returns the resulting taint state revision.
    pub fn clear_taint_supervisor_internal(&self) -> u64 {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.sealed {
            return guard.seq;
        }
        guard.seq += 1;
        guard.untrusted_read = false;
        guard.sensitive_read = false;
        guard.sources.clear();
        guard.seq
    }

    /// Raise the labels of `before` again, together with what was marked since. Returns one mark per
    /// distinct source, each with its new revision: untrusted ones first, and the latest one last.
    pub(crate) fn restore_taint(&self, before: &TaintSnapshot) -> Vec<(u64, TaintEventRecord)> {
        let mut guard = self.lock_state();
        if guard.sealed {
            return Vec::new();
        }
        let mut seen = BTreeSet::new();
        let latest_first = before.sources.iter().rev();
        let mut marks: Vec<_> = latest_first
            .filter(|s| seen.insert((&s.label, s.surface, &s.source)))
            .collect();
        marks.reverse();
        marks.sort_by_key(|s| s.label != "UNTRUSTED_READ");
        let mut restored = Vec::new();
        for mark in marks {
            guard.seq += 1;
            restored.push((guard.seq, mark.clone()));
        }
        guard.untrusted_read |= before.untrusted_read;
        guard.sensitive_read |= before.sensitive_read;
        guard.sources.splice(0..0, before.sources.iter().cloned());
        restored
    }

    /// Apply the pure evaluator to the current state. Labels and revision are read under one
    /// lock, so the record names exactly the state the verdict was based on.
    fn decide(&self, action: &SinkAction) -> SinkDecisionRecord {
        let (flags, taint_state_seq, closure) = {
            let mut guard = self.lock_state();
            (
                TaintFlags {
                    untrusted_read: guard.untrusted_read,
                    sensitive_read: guard.sensitive_read,
                },
                guard.seq,
                guard.current_closure(),
            )
        };
        let decision = if closure.is_some() {
            PolicyDecision {
                verdict: PreHumanVerdict::Deny,
                rule_id: GATES_CLOSED_RULE,
            }
        } else {
            evaluate_sink_policy(
                SinkPolicyView {
                    sink_policy: &self.sink_policy,
                    llm_hosts: &self.llm_hosts,
                },
                flags,
                action.kind,
                &action.target,
            )
        };
        SinkDecisionRecord {
            sink_kind: action.kind,
            decision,
            flags,
            taint_state_seq,
            cleared_state_seq: None,
            late_approval: None,
        }
    }

    /// Evaluate whether `action` is allowed, requires out-of-band human prompting, or is denied.
    pub fn evaluate_sink(&self, action: &SinkAction) -> SinkEvaluation {
        self.evaluate_sink_recorded(action).1
    }

    /// `evaluate_sink`, also returning the decision for the audit record.
    pub fn evaluate_sink_recorded(
        &self,
        action: &SinkAction,
    ) -> (SinkDecisionRecord, SinkEvaluation) {
        let record = self.decide(action);
        (record, Self::to_evaluation(action, &record))
    }

    fn to_evaluation(action: &SinkAction, record: &SinkDecisionRecord) -> SinkEvaluation {
        let action_sha256 = action.action_sha256();
        let reason = || {
            if record.decision.rule_id == GATES_CLOSED_RULE {
                return "the session's gates are closed because its hook evidence is incomplete"
                    .to_string();
            }
            format!(
                "session is tainted with UNTRUSTED_READ; {:?} sink '{} {} {}' is gated",
                action.kind, action.method, action.target, action.path
            )
        };
        match record.decision.verdict {
            PreHumanVerdict::Allow => SinkEvaluation::Allow { action_sha256 },
            PreHumanVerdict::Deny => SinkEvaluation::Deny {
                action_sha256,
                reason: reason(),
            },
            PreHumanVerdict::Prompt => SinkEvaluation::Prompt {
                action_sha256,
                reason: reason(),
            },
        }
    }

    /// Evaluate `action` and, if policy requires `prompt`, invoke the out-of-band `gate`.
    pub fn enforce_sink(
        &self,
        action: &SinkAction,
        gate: &dyn ApprovalGate,
    ) -> SinkEnforcementOutcome {
        self.enforce_sink_recorded(action, gate).1
    }

    /// `enforce_sink`, also returning the pre-human decision for the audit record. For a caller that
    /// carries out an allowed action itself. One that answers somebody else must use
    /// `enforce_sink_for`, because that peer can leave while a person decides.
    pub fn enforce_sink_recorded(
        &self,
        action: &SinkAction,
        gate: &dyn ApprovalGate,
    ) -> (SinkDecisionRecord, SinkEnforcementOutcome) {
        let enforced = self.enforce_sink_for(action, gate, &|| true);
        (enforced.record, enforced.outcome)
    }

    /// `enforce_sink_recorded` for a peer that waits for the answer. If `waits` says that it has
    /// gone when a person allows the action, nothing is allowed and no taint is cleared.
    pub(crate) fn enforce_sink_for(
        &self,
        action: &SinkAction,
        gate: &dyn ApprovalGate,
        waits: &dyn Fn() -> bool,
    ) -> EnforcedSink {
        self.enforce_sink_for_with_preview(action, gate, None, waits)
    }

    /// `enforce_sink_for`, passing an optional ephemeral preview to the approval gate.
    pub(crate) fn enforce_sink_for_with_preview(
        &self,
        action: &SinkAction,
        gate: &dyn ApprovalGate,
        preview: Option<&ApprovalPreview>,
        waits: &dyn Fn() -> bool,
    ) -> EnforcedSink {
        let mut record = self.decide(action);
        let mut cleared = None;
        let outcome = match Self::to_evaluation(action, &record) {
            SinkEvaluation::Allow { action_sha256 } => SinkEnforcementOutcome::Allowed {
                via_approval: false,
                cleared_taint: false,
                action_sha256,
            },
            SinkEvaluation::Deny {
                action_sha256,
                reason,
            } => SinkEnforcementOutcome::Denied {
                action_sha256,
                reason,
            },
            SinkEvaluation::Prompt {
                action_sha256,
                reason,
            } => {
                let snap = self.snapshot();
                let answer =
                    gate.request_approval_with_preview(action, &action_sha256, &snap, preview);
                // Revalidate under the state lock so shutdown sealing or gate closure
                // that occurred while waiting cannot be overwritten by a late approval.
                let mut guard = self.lock_state();
                if guard.sealed || guard.current_closure().is_some() {
                    SinkEnforcementOutcome::Denied {
                        action_sha256,
                        reason: if guard.sealed {
                            "the session has ended".to_string()
                        } else {
                            reason
                        },
                    }
                } else if answer.allows() && !waits() {
                    record.late_approval = Some(answer);
                    SinkEnforcementOutcome::Denied {
                        action_sha256,
                        reason: "the caller no longer waited when the approval came".to_string(),
                    }
                } else {
                    match answer {
                        ApprovalDecision::AllowOnce => SinkEnforcementOutcome::Allowed {
                            via_approval: true,
                            cleared_taint: false,
                            action_sha256,
                        },
                        ApprovalDecision::ClearTaintAndAllow => {
                            cleared = Some(TaintSnapshot {
                                clean: !guard.untrusted_read && !guard.sensitive_read,
                                untrusted_read: guard.untrusted_read,
                                sensitive_read: guard.sensitive_read,
                                sources: std::mem::take(&mut guard.sources),
                            });
                            guard.seq += 1;
                            guard.untrusted_read = false;
                            guard.sensitive_read = false;
                            record.cleared_state_seq = Some(guard.seq);
                            SinkEnforcementOutcome::Allowed {
                                via_approval: true,
                                cleared_taint: true,
                                action_sha256,
                            }
                        }
                        ApprovalDecision::Deny => SinkEnforcementOutcome::Denied {
                            action_sha256,
                            reason,
                        },
                        ApprovalDecision::Hold => SinkEnforcementOutcome::Held {
                            action_sha256,
                            reason,
                        },
                    }
                }
            }
        };
        EnforcedSink {
            record,
            outcome,
            cleared,
        }
    }
}

/// Mint a cryptographically random lowercase hex token of `num_bytes` bytes (2 * num_bytes hex chars).
pub fn mint_random_hex_token(num_bytes: usize) -> Result<Zeroizing<String>> {
    let mut raw = Zeroizing::new(vec![0u8; num_bytes]);
    getrandom::fill(&mut raw).map_err(|err| {
        TaintLockError::Taint(format!("OS CSPRNG failed while minting token: {}", err))
    })?;
    let mut out = Zeroizing::new(String::with_capacity(num_bytes * 2));
    for byte in raw.iter() {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", byte);
    }
    Ok(out)
}

/// Constant-time byte slice equality comparison for IPC and admin tokens.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod approval_display_tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn control_characters_do_not_change_prompt_lines() {
        let example = format!("one{}two{}three", char::from(10), char::from(13));
        let result = approval_display_text(&example).unwrap();
        assert_eq!(result.lines().count(), 1);
        assert!(result.contains("one") && result.contains("two") && result.contains("three"));
        assert_eq!(
            approval_display_text("plain text").as_deref(),
            Some("plain text")
        );
    }

    #[test]
    fn terminal_escape_and_direction_controls_are_rendered_as_text() {
        for codepoint in [0x1b, 0x202e, 0x2066, 0x2069] {
            let control = char::from_u32(codepoint).unwrap();
            let input = format!("left{control}right");
            let rendered = approval_display_text(&input).unwrap();
            assert!(!rendered.contains(control));
            assert_eq!(rendered, format!("left{}right", control.escape_unicode()));
            assert!(rendered.is_ascii());
        }
    }

    #[test]
    fn prompt_names_the_untrusted_source_and_not_a_later_sensitive_one() {
        let source = |label: &str, source: &str| TaintEventRecord {
            label: label.into(),
            surface: AuditSurface::Http,
            source: source.into(),
            timestamp: String::new(),
        };
        let snapshot = TaintSnapshot {
            clean: false,
            untrusted_read: true,
            sensitive_read: true,
            sources: vec![
                source("UNTRUSTED_READ", "workspace:issue-42.md"),
                source("SENSITIVE_READ", "POST https://api.example.test/v1"),
            ],
        };
        let action = SinkAction {
            surface: AuditSurface::Shell,
            kind: SinkKind::ShellNetworkWrite,
            target: "git".into(),
            method: "push".into(),
            path: "push origin main".into(),
            summary: "git push origin main".into(),
            payload_sha256: None,
        };
        let mut output = Vec::new();
        prompt_approval_on_streams(
            &mut Cursor::new(b"deny\n"),
            &mut output,
            &action,
            &action.action_sha256(),
            &snapshot,
        );
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains("taint_source:  workspace:issue-42.md\n"));
    }

    #[test]
    fn oversized_field_is_not_presented_for_approval() {
        let action = SinkAction {
            surface: AuditSurface::Supervisor,
            kind: SinkKind::Local,
            target: "fictional target".into(),
            method: "WRITE".into(),
            path: "local fixture".into(),
            summary: "private-marker".repeat(75),
            payload_sha256: None,
        };
        let snapshot = TaintSnapshot {
            clean: false,
            untrusted_read: true,
            sensitive_read: false,
            sources: Vec::new(),
        };
        let mut input = Cursor::new(b"allow\n");
        let mut output = Vec::new();
        let decision = prompt_approval_on_streams(
            &mut input,
            &mut output,
            &action,
            &action.action_sha256(),
            &snapshot,
        );
        assert_eq!(decision, ApprovalDecision::Deny);
        assert_eq!(input.position(), 0);
        let output = String::from_utf8(output).unwrap();
        assert!(!output.contains("private-marker"));
        assert!(output.contains("too long to present"));
    }
}
