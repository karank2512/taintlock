use std::collections::BTreeSet;
use std::fmt;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::audit::AuditSurface;
use crate::config::{Config, TaintSinkAction, UntrustedSinkPolicy};
use crate::error::{Result, TaintLockError};
use crate::lockfile::{canonical_json_string, sha256_hex};
use crate::timeutil::now_utc_rfc3339;

/// Identifier of the pre-human decision rules, recorded at session start so a log names the
/// evaluator that produced it. Change it whenever `evaluate_sink_policy` changes meaning.
pub const EVALUATOR_VERSION: &str = "taintlock.eval.v1";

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
}

impl SinkDecisionRecord {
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

/// Out-of-band approval gate invoked when a tainted Tier 1 sink policy is `prompt`.
pub trait ApprovalGate: Send + Sync {
    fn request_approval(
        &self,
        action: &SinkAction,
        action_sha256: &str,
        snapshot: &TaintSnapshot,
    ) -> ApprovalDecision;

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
        let Ok(tty_read) = OpenOptions::new().read(true).open("/dev/tty") else {
            return ApprovalDecision::Deny;
        };
        let Ok(mut tty_write) = OpenOptions::new().write(true).open("/dev/tty") else {
            return ApprovalDecision::Deny;
        };
        let mut reader = BufReader::new(tty_read);
        prompt_approval_on_streams(&mut reader, &mut tty_write, action, action_sha256, snapshot)
    }
}

pub(crate) fn approval_display_text(source: &str) -> Option<String> {
    const MAX_CHARS: usize = 512;
    let mut out = String::new();
    for (i, c) in source.chars().enumerate() {
        if i >= MAX_CHARS {
            return None;
        }
        if c.is_control()
            || matches!(
                c,
                '\u{061c}'
                    | '\u{200e}'
                    | '\u{200f}'
                    | '\u{2028}'..='\u{202e}'
                    | '\u{2066}'..='\u{2069}'
            )
        {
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

    let prompt = format!(
        "\n[TAINTLOCK APPROVAL REQUIRED]\n\
         taint_state:   {}\n\
         taint_source:  {}\n\
         action:        {} {} {}\n\
         summary:       {}\n\
         action_sha256: {}\n\
         decision ([a]llow once / [d]eny / [c]lear taint): ",
        label_str, source, method, target, path, summary, digest
    );

    if writer.write_all(prompt.as_bytes()).is_err() || writer.flush().is_err() {
        return ApprovalDecision::Deny;
    }

    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) | Err(_) => ApprovalDecision::Deny,
        Ok(_) => match line.trim().to_ascii_lowercase().as_str() {
            "a" | "allow" => ApprovalDecision::AllowOnce,
            "c" | "clear" => ApprovalDecision::ClearTaintAndAllow,
            "d" | "deny" => ApprovalDecision::Deny,
            _ => ApprovalDecision::Deny,
        },
    }
}

#[derive(Default)]
struct TaintState {
    /// Incremented by every mark and clear so records from different surfaces can be ordered.
    seq: u64,
    untrusted_read: bool,
    sensitive_read: bool,
    sources: Vec<TaintEventRecord>,
}

/// Thread-safe cross-surface session taint state machine shared across the TLS proxy,
/// MCP stdio proxy (via UDS IPC), and shell shims.
pub struct TaintEngine {
    state: Mutex<TaintState>,
    sink_policy: UntrustedSinkPolicy,
    llm_hosts: BTreeSet<String>,
    trusted_read_hosts: BTreeSet<String>,
    admin_nonce: Zeroizing<String>,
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
        })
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
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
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
        Ok(self.clear_taint_supervisor_internal())
    }

    /// Supervisor-internal clear used by the out-of-band `/dev/tty` human approval gate.
    /// Returns the resulting taint state revision.
    pub fn clear_taint_supervisor_internal(&self) -> u64 {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.seq += 1;
        guard.untrusted_read = false;
        guard.sensitive_read = false;
        guard.sources.clear();
        guard.seq
    }

    /// Apply the pure evaluator to the current state. Labels and revision are read under one
    /// lock, so the record names exactly the state the verdict was based on.
    fn decide(&self, action: &SinkAction) -> SinkDecisionRecord {
        let (flags, taint_state_seq) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (
                TaintFlags {
                    untrusted_read: guard.untrusted_read,
                    sensitive_read: guard.sensitive_read,
                },
                guard.seq,
            )
        };
        SinkDecisionRecord {
            sink_kind: action.kind,
            decision: evaluate_sink_policy(
                SinkPolicyView {
                    sink_policy: &self.sink_policy,
                    llm_hosts: &self.llm_hosts,
                },
                flags,
                action.kind,
                &action.target,
            ),
            flags,
            taint_state_seq,
            cleared_state_seq: None,
        }
    }

    /// Evaluate whether `action` is allowed, requires out-of-band human prompting, or is denied.
    pub fn evaluate_sink(&self, action: &SinkAction) -> SinkEvaluation {
        Self::to_evaluation(action, &self.decide(action))
    }

    fn to_evaluation(action: &SinkAction, record: &SinkDecisionRecord) -> SinkEvaluation {
        let action_sha256 = action.action_sha256();
        let reason = || {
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

    /// `enforce_sink`, also returning the pre-human decision for the audit record.
    pub fn enforce_sink_recorded(
        &self,
        action: &SinkAction,
        gate: &dyn ApprovalGate,
    ) -> (SinkDecisionRecord, SinkEnforcementOutcome) {
        let mut record = self.decide(action);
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
                match gate.request_approval(action, &action_sha256, &snap) {
                    ApprovalDecision::AllowOnce => SinkEnforcementOutcome::Allowed {
                        via_approval: true,
                        cleared_taint: false,
                        action_sha256,
                    },
                    ApprovalDecision::ClearTaintAndAllow => {
                        record.cleared_state_seq = Some(self.clear_taint_supervisor_internal());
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
        };
        (record, outcome)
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
