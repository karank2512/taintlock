//! Read-only provenance extracted from a verified audit chain.
//!
//! Everything here reports what the log recorded and in which order. The taint rule is
//! session-wide, so an observed source is never presented as the cause of a decision.
use super::*;
use crate::audit::{scan_audit_reader, AuditDecision, AuditRecord};
use crate::hook_policy::{INCOMPLETE_EVENT, INVALIDATED_EVENT, VERIFIED_EVENT};
use crate::provenance::{HOOK_CHANNEL, READ_INTENT_LABEL, READ_INTENT_STAGE, SOURCE_READ_EVENT};
use crate::taint::{
    GateClosure, GATES_CLOSED_RULE, LATE_APPROVAL_EVENT, UNDELIVERED_APPROVAL_EVENT,
};

pub(super) const SCOPE_NOTE: &str = "Session-level rule: any untrusted read gates later Tier 1 actions in the same session. Listed sources were observed before the decision; this does not prove that a source influenced the model or caused the action.";
/// Bound on the trusted reads, and on the decisions, listed per session. Reads that were not
/// classified as trusted are never dropped: they are what a held action has to explain.
const MAX_EVENTS: usize = 256;
/// Labels for `source_read_observed`. They describe the classification of a read, while
/// `*_READ` labels describe a mark on the session.
pub(super) const TRUSTED_OBSERVED: &str = "TRUSTED_OBSERVED";
pub(super) const UNTRUSTED_OBSERVED: &str = "UNTRUSTED_OBSERVED";
pub(super) const UNCLASSIFIED_OBSERVED: &str = "UNCLASSIFIED_OBSERVED";
/// An untrusted mark on the session.
pub(super) const UNTRUSTED_READ: &str = "UNTRUSTED_READ";

/// Why an event was recorded: fixed vocabulary for `DecisionEvent::category`.
pub(super) const POLICY: &str = "policy";
pub(super) const SESSION_INTEGRITY: &str = "session_integrity";
pub(super) const MCP_SERVER_STOPPED: &str = "mcp_server_stopped";
pub(super) const MCP_UNSUPERVISED: &str = "mcp_unsupervised";
pub(super) const BOUNDARY: &str = "boundary";
pub(super) const OTHER: &str = "other";

/// The category of a recorded event. It is read from fixed names only, never from free text:
/// a `reason` counts only when it is exactly one of the `GateClosure` texts.
fn category_of(event_type: &str, details: &Value) -> &'static str {
    let closure = || {
        details["reason"]
            .as_str()
            .and_then(GateClosure::known_reason)
    };
    // Closed gates come first, because the event name alone would read as a policy decision.
    if details["policy_rule"] == GATES_CLOSED_RULE
        || (event_type == "egress_denied" && closure().is_some())
    {
        return SESSION_INTEGRITY;
    }
    match event_type {
        INVALIDATED_EVENT
        | INCOMPLETE_EVENT
        | "hook_unsandboxed_shell"
        | "hook_orphan_completion"
        | "hook_call_conflict" => SESSION_INTEGRITY,
        "mcp_rug_pull_killed" | "mcp_schema_pin_denied" | "mcp_oversized_response_killed" => {
            MCP_SERVER_STOPPED
        }
        "mcp_sink_denied" if details["evaluation_record"] == "unavailable" => MCP_UNSUPERVISED,
        HELD_EVENT_TYPE
        | "taint_sink_approved_once"
        | "taint_sink_allowed"
        | "taint_sink_denied"
        | LATE_APPROVAL_EVENT
        | UNDELIVERED_APPROVAL_EVENT
        | "taint_cleared_by_human"
        | "taint_cleared_by_admin"
        | "mcp_sink_denied" => POLICY,
        "egress_denied"
        | "shell_egress_denied"
        | "shell_socks_refused"
        | "shell_socks_refused_more"
        | "http_upgrade_denied"
        | "http_body_too_large"
        | "secret_injection_denied"
        | "plaintext_secret_denied"
        | "ipc_auth_denied"
        | "taint_clear_denied"
        | "local_read_refused"
        | "hook_tool_denied"
        | "hook_sink_refused" => BOUNDARY,
        _ => OTHER,
    }
}

/// Reason of an incomplete hook verdict, as the supervisor writes it.
const INCOMPLETE_REASON: &str = "a tool call or a supervisor connection has no recorded end";

/// Whether a source, as JSON, was itself recorded as untrusted. A pending record with several
/// labels names one source without saying which label it raised, so that is not enough.
pub(super) fn is_untrusted(source: &Value) -> bool {
    source["label"] == UNTRUSTED_READ || source["label"] == UNTRUSTED_OBSERVED
}

/// The named untrusted entries of an `observed_sources` list, in recorded order.
pub(super) fn untrusted_only(sources: &[Value]) -> Vec<Value> {
    sources
        .iter()
        .filter(|s| is_untrusted(s) && s["source"].as_str().is_some_and(|n| !n.is_empty()))
        .cloned()
        .collect()
}

pub(super) struct SourceEvent {
    pub seq: u64,
    pub timestamp: String,
    pub surface: String,
    pub event_type: String,
    pub source: String,
    pub label: &'static str,
    /// Whether a `source_read_observed` record says that the read marked the session.
    pub raised_state: Option<bool>,
    /// A vendor hook announced the read. Nothing shows that it happened or returned anything.
    pub attempted: bool,
    /// A label that was raised again because the clear before it was taken back. Not another read.
    pub restored: bool,
    cleared: bool,
}

impl SourceEvent {
    pub fn to_json(&self) -> Value {
        let mut row = json!({
            "surface": self.surface, "source": self.source, "event_type": self.event_type,
            "timestamp": self.timestamp, "audit_seq": self.seq, "label": self.label,
            "raised_state": self.raised_state,
        });
        if self.attempted {
            row["evidence"] = json!(READ_INTENT_LABEL);
        }
        if self.restored {
            row["restored"] = json!(true);
        }
        row
    }
}

pub(super) struct DecisionEvent {
    pub seq: u64,
    pub timestamp: String,
    pub surface: String,
    pub event_type: String,
    pub outcome: &'static str,
    pub category: &'static str,
    pub pending_id: Option<String>,
    pub proposal_sha256: Option<String>,
    pub action_sha256: Option<String>,
    pub target: String,
    pub method: String,
    pub path: String,
    pub reason: Option<String>,
    pub rule: Value,
    /// Sources recorded earlier in the session and not cleared before this decision.
    pub source_seqs: Vec<u64>,
    /// Every trusted read recorded earlier in the session, listed or not.
    pub trusted_reads: u64,
}

impl DecisionEvent {
    pub fn to_json(&self) -> Value {
        json!({
            "event_type": self.event_type, "outcome": self.outcome, "category": self.category,
            "surface": self.surface,
            "timestamp": self.timestamp, "audit_seq": self.seq, "pending_id": self.pending_id,
            "proposal_sha256": self.proposal_sha256, "action_sha256": self.action_sha256,
            "target": self.target, "method": self.method, "path": self.path,
            "reason": self.reason, "policy_rule": self.rule,
            "observed_source_seqs": self.source_seqs,
        })
    }

    /// Whether this records the refusal of one action. The hook verdict of a session and the stop
    /// of an MCP server are recorded as denials too, but neither refuses an action.
    pub fn refuses_action(&self) -> bool {
        matches!(self.outcome, "denied" | "killed")
            && self.category != MCP_SERVER_STOPPED
            && !matches!(
                self.event_type.as_str(),
                INVALIDATED_EVENT | INCOMPLETE_EVENT
            )
    }
}

pub(super) struct SessionLog {
    pub id: String,
    pub first_at: String,
    pub last_at: String,
    pub last_seq: u64,
    pub events: u64,
    /// Fixed-vocabulary description of how the session ended.
    pub ended: String,
    pub sources: Vec<SourceEvent>,
    pub sources_total: u64,
    pub trusted_reads: u64,
    pub decisions: Vec<DecisionEvent>,
    pub decisions_total: u64,
    /// The last recorded hook verdict of the session, in fixed words.
    pub hook_evidence: &'static str,
    /// The reason of that verdict, only if it is one of the fixed texts. Any other text could
    /// carry a name, so it stays with the decision.
    pub hook_closure: Option<&'static str>,
    /// MCP proxies that ran with their protection switched off.
    pub unprotected_mcp_starts: u64,
    /// Running totals. Unlike a count over `decisions`, no later event can push an entry out.
    pub server_stops: u64,
    pub integrity_refusals: u64,
    pub unsupervised_refusals: u64,
}

impl SessionLog {
    pub fn to_json(&self) -> Value {
        let sources: Vec<Value> = self.sources.iter().map(SourceEvent::to_json).collect();
        json!({
            "session_id": self.id, "started_at": self.first_at, "last_event_at": self.last_at,
            "events": self.events, "ended": self.ended,
            "untrusted_sources": untrusted_only(&sources),
            "trusted_read_count": self.trusted_reads,
            "observed_sources": sources,
            "observed_sources_total": self.sources_total,
            "decisions": self.decisions.iter().map(DecisionEvent::to_json).collect::<Vec<_>>(),
            "decisions_total": self.decisions_total,
            "hook_evidence": self.hook_evidence,
            "unprotected_mcp_starts": self.unprotected_mcp_starts,
            "attention": self.attention(),
        })
    }

    /// Findings that no approval status covers, at most one for each code. `text` is fixed apart
    /// from a count and a fixed reason. Names, paths and recorded reasons never enter it.
    pub fn attention(&self) -> Vec<Value> {
        let mut found = Vec::new();
        let mut add = |code: &str, count: u64, detail: Option<&str>, text: String| {
            if count > 0 {
                found.push(json!({
                    "code": code, "evidence": "audit", "simulated": false, "count": count,
                    "session_id": self.id, "pending_ids": [], "detail": detail,
                    "text": format!("RECORDED: {text}"),
                }));
            }
        };
        let because = match self.hook_closure {
            Some(reason) => format!(" ({reason})"),
            None => String::new(),
        };
        match self.hook_evidence {
            "invalidated" => add(
                "hook_evidence_invalidated",
                1,
                self.hook_closure,
                format!("this session's hook evidence was invalidated{because}. Tool calls the vendor did not report are not in this log, so what the agent did beyond the listed events is UNKNOWN."),
            ),
            "incomplete" => add(
                "hook_evidence_incomplete",
                1,
                self.hook_closure,
                format!("this session's hook evidence is incomplete{because}. What happened in the unfinished part is UNKNOWN."),
            ),
            "not recorded" => add(
                "gates_closed_refusals",
                self.integrity_refusals,
                None,
                format!("{} event(s) show closed session gates or failed hook evidence. No policy rule decided these, and no session verdict is recorded.", self.integrity_refusals),
            ),
            _ => {}
        }
        add(
            "mcp_server_stopped",
            self.server_stops,
            None,
            format!("{} MCP server stop(s): a tools/list that no longer matched its pin, a refused first pin, or an oversized response. Inspect the change before you pin again.", self.server_stops),
        );
        add(
            "mcp_unsupervised_refused",
            self.unsupervised_refusals,
            None,
            format!("{} MCP call(s) were refused without a decision from a supervisor: none was attached, or it did not answer. Start the client under `taintlock run`.", self.unsupervised_refusals),
        );
        add(
            "mcp_unprotected",
            self.unprotected_mcp_starts,
            None,
            format!("{} MCP proxy start(s) with --allow-unsupervised-no-protection. The external_write and exec tools behind them were NOT gated, and calls to them are not recorded here, so what they did is UNKNOWN.", self.unprotected_mcp_starts),
        );
        found
    }

    fn observe(&mut self, r: &AuditRecord) {
        self.last_at.clone_from(&r.timestamp);
        self.last_seq = r.seq;
        self.events += 1;
        let text = |key: &str| r.details[key].as_str().map(str::to_string);
        let surface = tag(&r.surface);
        // Recorded as information or as a denial, but never a decision about an action.
        let verdict = match r.event_type.as_str() {
            VERIFIED_EVENT => Some("verified"),
            INVALIDATED_EVENT => Some("invalidated"),
            INCOMPLETE_EVENT => Some("incomplete"),
            _ => None,
        };
        if let Some(verdict) = verdict {
            self.hook_evidence = verdict;
            self.hook_closure = r.details["reason"].as_str().and_then(|reason| {
                GateClosure::known_reason(reason)
                    .or((reason == INCOMPLETE_REASON).then_some(INCOMPLETE_REASON))
            });
        }
        if r.event_type == "mcp_unsupervised_no_protection" {
            self.unprotected_mcp_starts += 1;
        }
        match r.event_type.as_str() {
            "session_end" => {
                self.ended = match (
                    r.details["exit_code"].as_i64(),
                    r.details["outcome"].as_str(),
                ) {
                    (Some(code), _) => format!("command exited with code {code}"),
                    (_, Some("timed_out")) => "command timed out".to_string(),
                    (_, Some("output_unavailable")) => "output became unavailable".to_string(),
                    (_, Some("hooks_invalidated")) => {
                        "stopped: the session's hook evidence was invalidated".to_string()
                    }
                    (_, Some("hooks_incomplete")) => {
                        "ended with incomplete hook evidence".to_string()
                    }
                    (_, Some("worker_error")) => "stopped by a supervisor error".to_string(),
                    _ => "ended without an exit code".to_string(),
                }
            }
            "session_interrupted" => self.ended = "interrupted by a signal".to_string(),
            kind @ (SOURCE_READ_EVENT
            | "mcp_untrusted_read"
            | "taint_marked_untrusted"
            | "taint_marked_sensitive") => {
                self.sources_total += 1;
                let label = match (kind, r.details["classification"].as_str()) {
                    ("taint_marked_sensitive", _) => "SENSITIVE_READ",
                    (SOURCE_READ_EVENT, Some("trusted")) => TRUSTED_OBSERVED,
                    (SOURCE_READ_EVENT, Some("untrusted")) => UNTRUSTED_OBSERVED,
                    (SOURCE_READ_EVENT, _) => UNCLASSIFIED_OBSERVED,
                    _ => UNTRUSTED_READ,
                };
                if label == TRUSTED_OBSERVED {
                    self.trusted_reads += 1;
                    // Only an older trusted read makes room for a trusted read.
                    if self.trusted_reads > MAX_EVENTS as u64 {
                        let oldest = self.sources.iter().position(|s| s.label == label);
                        self.sources.remove(oldest.unwrap_or(0));
                    }
                }
                self.sources.push(SourceEvent {
                    seq: r.seq,
                    timestamp: r.timestamp.clone(),
                    surface,
                    event_type: kind.to_string(),
                    source: ["source", "source_identity", "host"]
                        .into_iter()
                        .find_map(text)
                        .unwrap_or_else(|| "UNKNOWN".to_string()),
                    label,
                    raised_state: r.details["raised_state"]
                        .as_bool()
                        .filter(|_| kind == SOURCE_READ_EVENT),
                    attempted: r.details["channel"] == HOOK_CHANNEL
                        && r.details["stage"] == READ_INTENT_STAGE,
                    restored: r.details["restored"] == true,
                    cleared: false,
                });
            }
            kind => {
                let Some(outcome) = outcome_of(kind, r.decision) else {
                    return;
                };
                let target = ["target", "host", "server"].into_iter().find_map(text);
                let method = ["method", "tool"].into_iter().find_map(text);
                let (target, method) = (target.unwrap_or_default(), method.unwrap_or_default());
                // The supervisor and the MCP proxy both log one refused MCP call.
                if kind == "mcp_sink_denied"
                    && self.decisions.last().is_some_and(|d| {
                        d.event_type == "taint_sink_denied"
                            && d.target == target
                            && d.method == method
                    })
                {
                    return;
                }
                let reason = text("reason");
                let category = category_of(kind, &r.details);
                self.decisions_total += 1;
                match category {
                    MCP_SERVER_STOPPED => self.server_stops += 1,
                    SESSION_INTEGRITY if verdict.is_none() => self.integrity_refusals += 1,
                    MCP_UNSUPERVISED => self.unsupervised_refusals += 1,
                    _ => {}
                }
                if self.decisions.len() == MAX_EVENTS {
                    let oldest = self.decisions.iter().position(|d| d.outcome != "held");
                    self.decisions.remove(oldest.unwrap_or(0));
                }
                self.decisions.push(DecisionEvent {
                    seq: r.seq,
                    timestamp: r.timestamp.clone(),
                    rule: recorded_rule(&r.details)
                        .unwrap_or_else(|| rule_for(kind, &surface, reason.as_deref())),
                    surface,
                    event_type: kind.to_string(),
                    outcome,
                    category,
                    pending_id: text("pending_id"),
                    proposal_sha256: text("proposal_sha256"),
                    action_sha256: text("action_sha256"),
                    target,
                    method,
                    path: text("path").unwrap_or_default(),
                    reason,
                    source_seqs: self
                        .sources
                        .iter()
                        .filter(|s| !s.cleared)
                        .map(|s| s.seq)
                        .collect(),
                    trusted_reads: self.trusted_reads,
                });
                if outcome == "taint_cleared" {
                    // Trusted reads never marked the session, so there is nothing to clear.
                    for s in &mut self.sources {
                        s.cleared |= s.label != TRUSTED_OBSERVED;
                    }
                }
            }
        }
    }
}

fn tag<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

fn outcome_of(event_type: &str, decision: AuditDecision) -> Option<&'static str> {
    Some(match (event_type, decision) {
        (HELD_EVENT_TYPE, _) => "held",
        ("taint_sink_approved_once", _) => "approved_once_in_session",
        // Not a second refusal: it says what became of the approval before it.
        (UNDELIVERED_APPROVAL_EVENT, _) => "approval_not_delivered",
        ("taint_sink_allowed", _) => "allowed",
        ("taint_cleared_by_human" | "taint_cleared_by_admin", _) => "taint_cleared",
        (_, AuditDecision::Deny) => "denied",
        (_, AuditDecision::Kill) => "killed",
        _ => return None,
    })
}

/// Rule ids written to `policy_rule`: the evaluator's, and the one for closed gates.
pub(super) const RULE_IDS: [&str; 6] = [
    "clean_session_allow",
    GATES_CLOSED_RULE,
    "tier0_llm_host",
    "tier0_local",
    "untrusted_sink_deny",
    "untrusted_sink_prompt",
];

fn config_rule(key: &str) -> String {
    format!("taint.on_untrusted_read.{key}")
}

/// The verdict the evaluator reached before any person was asked, as the decision event
/// recorded it. `None` for older events, and for events that only refer to another record.
fn recorded_rule(details: &Value) -> Option<Value> {
    let rule_id = details["policy_rule"].as_str();
    let verdict = match (details["pre_human_verdict"].as_str(), rule_id) {
        (Some(v @ ("allow" | "prompt" | "deny")), _) => v,
        (None, Some("untrusted_sink_prompt")) => "prompt",
        (None, Some("untrusted_sink_deny")) => "deny",
        (None, Some(id)) if RULE_IDS.contains(&id) => "allow",
        _ => return None,
    };
    if rule_id == Some(GATES_CLOSED_RULE) {
        return Some(json!({
            "trigger": null, "rule": null, "value": verdict, "policy_rule_id": rule_id,
            "basis": "recorded",
            "basis_detail": "the session's gates were closed because its hook evidence is incomplete; no policy rule decided this",
        }));
    }
    let key = match details["sink_kind"].as_str() {
        Some("external_http_write") => "external_write",
        Some(kind @ ("mcp_external_write" | "mcp_exec" | "shell_network_write")) => kind,
        _ => "UNKNOWN",
    };
    // `on_untrusted_read` applies only once the session is marked, so an allow names no rule.
    let gated = verdict != "allow";
    Some(json!({
        "trigger": gated.then_some("UNTRUSTED_READ"), "rule": gated.then(|| config_rule(key)),
        "value": verdict, "policy_rule_id": rule_id, "basis": "recorded",
        "basis_detail": "the decision event records the verdict reached before any person was asked",
    }))
}

/// The `on_untrusted_read` rule implied by an event that records no verdict of its own.
pub(super) fn rule_for(event_type: &str, surface: &str, reason: Option<&str>) -> Value {
    let (value, detail) = match event_type {
        HELD_EVENT_TYPE => (
            "prompt",
            "only a prompt rule reaches the hold gate (--non-interactive hold)",
        ),
        "taint_sink_approved_once" => ("prompt", "only a prompt rule asks a person"),
        "taint_sink_denied" => (
            "deny, or prompt that was not approved",
            "the audit does not record which of the two applied",
        ),
        _ => return Value::Null,
    };
    let kind = reason
        .and_then(|r| r.strip_prefix("session is tainted with UNTRUSTED_READ; "))
        .and_then(|r| r.split(" sink '").next());
    let key = match (kind, surface) {
        (Some("ExternalHttpWrite"), _) | (None, "http") => "external_write",
        (Some("McpExternalWrite"), _) => "mcp_external_write",
        (Some("McpExec"), _) => "mcp_exec",
        (Some("ShellNetworkWrite"), _) | (None, "shell") => "shell_network_write",
        _ => "UNKNOWN",
    };
    json!({
        "trigger": "UNTRUSTED_READ", "rule": config_rule(key), "value": value,
        "policy_rule_id": null, "basis": "inferred", "basis_detail": detail,
    })
}

/// One read of the audit file. `Verified` is reached only if the whole chain checks out.
pub(super) enum AuditLog {
    NotSupplied,
    Unavailable,
    NotAFile,
    Unreadable(PathBuf),
    Broken(PathBuf),
    Verified {
        path: PathBuf,
        records: u64,
        held: Vec<AuditRecord>,
        sessions: Vec<SessionLog>,
    },
}

impl AuditLog {
    pub fn load(path: Option<&Path>) -> Self {
        let Some(path) = path else {
            return Self::NotSupplied;
        };
        let Ok(path) = fs::canonicalize(path) else {
            return Self::Unavailable;
        };
        if !path.is_file() {
            return Self::NotAFile;
        }
        let Ok(file) = File::open(&path) else {
            return Self::Unreadable(path);
        };
        let mut held = Vec::new();
        let mut sessions: Vec<SessionLog> = Vec::new();
        let mut index: BTreeMap<String, usize> = BTreeMap::new();
        let chain = scan_audit_reader(io::BufReader::new(file), |r| {
            if r.event_type == HELD_EVENT_TYPE {
                held.push(r.clone());
            }
            let at = *index.entry(r.session_id.clone()).or_insert_with(|| {
                sessions.push(SessionLog {
                    id: r.session_id.clone(),
                    first_at: r.timestamp.clone(),
                    last_at: String::new(),
                    last_seq: r.seq,
                    events: 0,
                    ended: "no end recorded (still running, or the log stops early)".to_string(),
                    sources: Vec::new(),
                    sources_total: 0,
                    trusted_reads: 0,
                    decisions: Vec::new(),
                    decisions_total: 0,
                    hook_evidence: "not recorded",
                    hook_closure: None,
                    unprotected_mcp_starts: 0,
                    server_stops: 0,
                    integrity_refusals: 0,
                    unsupervised_refusals: 0,
                });
                sessions.len() - 1
            });
            sessions[at].observe(r);
        });
        match chain {
            Err(_) => Self::Broken(path),
            Ok(report) => Self::Verified {
                path,
                records: report.record_count,
                held,
                sessions,
            },
        }
    }

    /// Whether this log verifies and records the hold of proposal `p`.
    pub fn evidence(&self, p: &Value) -> &'static str {
        let path = match self {
            Self::NotSupplied => return "UNKNOWN (audit not supplied)",
            Self::Unavailable => return "UNVERIFIED (audit unavailable)",
            Self::NotAFile => return "UNVERIFIED (audit path unlinked)",
            Self::Unreadable(path) | Self::Broken(path) | Self::Verified { path, .. } => path,
        };
        if sha256_hex(path.as_os_str().as_encoded_bytes())
            != str_at(p, "/held_audit/audit_path_sha256")
        {
            return "UNVERIFIED (audit path unlinked)";
        }
        match self {
            Self::Verified { held, .. } if held.iter().any(|e| links(e, p)) => {
                "VERIFIED chain + linked hold only"
            }
            Self::Verified { .. } => "UNVERIFIED hold (valid chain, no linked event)",
            Self::Broken(_) => "UNVERIFIED (audit chain failed)",
            _ => "UNVERIFIED (audit unreadable)",
        }
    }

    pub fn sessions(&self) -> &[SessionLog] {
        match self {
            Self::Verified { sessions, .. } => sessions,
            _ => &[],
        }
    }

    pub fn chain_status(&self) -> &'static str {
        match self {
            Self::NotSupplied => "not supplied",
            Self::Unavailable => "UNVERIFIED (audit unavailable)",
            Self::NotAFile => "UNVERIFIED (not a regular file)",
            Self::Unreadable(_) => "UNVERIFIED (audit unreadable)",
            Self::Broken(_) => "UNVERIFIED (audit chain failed)",
            Self::Verified { .. } => "VERIFIED (internal hash chain only)",
        }
    }

    pub fn records(&self) -> Option<u64> {
        match self {
            Self::Verified { records, .. } => Some(*records),
            _ => None,
        }
    }

    /// Sources and decision linked to a held proposal, or `None` when the log does not
    /// verify that hold.
    pub fn linked_hold(&self, p: &Value) -> Option<(&SessionLog, &DecisionEvent)> {
        let Self::Verified { held, sessions, .. } = self else {
            return None;
        };
        let event = held.iter().find(|e| links(e, p))?;
        let session = sessions.iter().find(|s| s.id == event.session_id)?;
        let decision = session.decisions.iter().find(|d| d.seq == event.seq)?;
        self.evidence(p)
            .starts_with("VERIFIED")
            .then_some((session, decision))
    }
}

fn links(event: &AuditRecord, p: &Value) -> bool {
    event.session_id == str_at(p, "/session_id")
        && event.decision == AuditDecision::Prompt
        && event.details["simulated"] == true
        && event.details["pending_id"] == p["pending_id"]
        && event.details["proposal_sha256"] == p["proposal_sha256"]
        && event.details["action_sha256"] == p["action_sha256"]
}
