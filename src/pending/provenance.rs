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
use std::rc::Rc;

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
        "mcp_sink_denied" => match details["evaluation_record"].as_str() {
            Some("unavailable") => MCP_UNSUPERVISED,
            Some("supervisor") => POLICY,
            // Without that tag, only a recorded verdict shows that a supervisor decided.
            _ if recorded_rule(details).is_some() => POLICY,
            _ => OTHER,
        },
        HELD_EVENT_TYPE
        | "taint_sink_approved_once"
        | "taint_sink_allowed"
        | "taint_sink_denied"
        | LATE_APPROVAL_EVENT
        | UNDELIVERED_APPROVAL_EVENT
        | "taint_cleared_by_human"
        | "taint_cleared_by_admin" => POLICY,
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

/// How a session ended, for the three outcomes that older versions did not tell apart.
const ENDED_INVALIDATED: &str = "stopped: the session's hook evidence was invalidated";
const ENDED_INCOMPLETE: &str = "ended with incomplete hook evidence";
const ENDED_WORKER_ERROR: &str = "stopped by a supervisor error";
/// What is said of any other end without an exit code, and what older versions said of all three.
pub(super) const ENDED_UNNAMED: &str = "ended without an exit code";
pub(super) const ENDED_NAMED: [&str; 3] = [ENDED_INVALIDATED, ENDED_INCOMPLETE, ENDED_WORKER_ERROR];

/// Why one action was refused. Every refusal has exactly one cause, so the counts of a session add
/// up to its refusals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refusal {
    DenyRule,
    PromptRule,
    LateApproval,
    DenyOrPrompt,
    /// The policy refused it, but the record names no rule that would explain that.
    Unexplained,
    GatesClosed,
    /// The hook door recorded a denial about a call that may already have run.
    HookRecord,
    Unsupervised,
    Boundary,
    Unclassified,
}

impl Refusal {
    /// In the order in which a summary lists them.
    pub const ALL: [Self; 10] = [
        Self::DenyRule,
        Self::PromptRule,
        Self::LateApproval,
        Self::DenyOrPrompt,
        Self::Unexplained,
        Self::GatesClosed,
        Self::HookRecord,
        Self::Unsupervised,
        Self::Boundary,
        Self::Unclassified,
    ];

    pub fn text(self) -> &'static str {
        match self {
            Self::DenyRule => "refused outright by a deny rule.",
            Self::PromptRule => "stopped by a prompt rule: the policy asked for a person, and no approval was given for them.",
            Self::LateApproval => "approved by a person only after the caller had stopped waiting, so that approval had no effect.",
            Self::DenyOrPrompt => "refused by a deny rule or an unapproved prompt; the audit does not record which.",
            Self::Unexplained => "refused after a policy decision; the record names no rule that explains the refusal.",
            Self::GatesClosed => "refused because the session's gates were closed. No policy rule decided these.",
            Self::HookRecord => "recorded because hook evidence failed: a call ID was reused, or a call had no admission or no sandbox. This does not show that the call was prevented; it may already have completed.",
            Self::Unsupervised => "refused while the proxy had no usable evaluation record.",
            Self::Boundary => "refused at a network, secret, file, control or hook boundary, before any taint rule applied.",
            Self::Unclassified => "refused for a reason this review does not classify.",
        }
    }
}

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

    /// Why this event refused one action, or `None` if it refused none. The hook verdict of a
    /// session and the stop of an MCP server are recorded as denials too, but neither refuses an
    /// action. The category decides first, so a late approval counts as one only under `policy`.
    pub fn refusal(&self) -> Option<Refusal> {
        if !matches!(self.outcome, "denied" | "killed") {
            return None;
        }
        Some(match (self.category, self.event_type.as_str()) {
            (MCP_SERVER_STOPPED, _) | (_, INVALIDATED_EVENT | INCOMPLETE_EVENT) => return None,
            (
                SESSION_INTEGRITY,
                "hook_unsandboxed_shell" | "hook_orphan_completion" | "hook_call_conflict",
            ) => Refusal::HookRecord,
            (SESSION_INTEGRITY, _) => Refusal::GatesClosed,
            (MCP_UNSUPERVISED, _) => Refusal::Unsupervised,
            (BOUNDARY, _) => Refusal::Boundary,
            (POLICY, LATE_APPROVAL_EVENT) => Refusal::LateApproval,
            (POLICY, _) => match (self.rule["basis"].as_str(), self.rule["value"].as_str()) {
                (Some("recorded"), Some("deny")) => Refusal::DenyRule,
                (Some("recorded"), Some("prompt")) => Refusal::PromptRule,
                (Some("inferred"), _) => Refusal::DenyOrPrompt,
                _ => Refusal::Unexplained,
            },
            _ => Refusal::Unclassified,
        })
    }
}

/// A refused MCP call in the record of the supervisor. The proxy may log it once more.
struct McpRefusal {
    seq: u64,
    server: String,
    tool: String,
    action_sha256: Option<String>,
}

/// What a refusal in the record of the MCP proxy says about the same call in the record of the
/// supervisor.
enum ProxyRow {
    /// Not a copy, so a refusal of its own.
    Own,
    /// The copy of a refusal of the same action digest.
    Copy,
    /// It carries no digest. What it may copy is known only once every digest has found its match.
    Undecided { server: String, tool: String },
}

/// List a decision. A full list drops its oldest entry that is not a hold.
fn keep(rows: &mut Vec<Rc<DecisionEvent>>, d: Rc<DecisionEvent>) {
    if rows.len() == MAX_EVENTS {
        let oldest = rows.iter().position(|d| d.outcome != "held");
        rows.remove(oldest.unwrap_or(0));
    }
    rows.push(d);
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
    pub decisions: Vec<Rc<DecisionEvent>>,
    pub decisions_total: u64,
    /// The decisions as a handoff has always listed them: a proxy record is left out only if it
    /// directly follows a denial of the same names. Holds are looked up here as well, so the
    /// approval status does not depend on how `decisions` pairs records.
    pub export_decisions: Vec<Rc<DecisionEvent>>,
    mcp_refusals: Vec<McpRefusal>,
    /// Proxy records without a digest, by server and tool, until `settle` decides on them.
    undecided: Vec<(String, String, Rc<DecisionEvent>)>,
    /// The last recorded hook verdict of the session, in fixed words.
    pub hook_evidence: &'static str,
    /// The reason of that verdict, only if it is a fixed text that belongs to it. Any other text
    /// could carry a name, so it stays with the decision.
    pub hook_closure: Option<&'static str>,
    /// MCP proxies that ran with their protection switched off.
    pub unprotected_mcp_starts: u64,
    /// Running totals. Unlike a count over `decisions`, no later event can push an entry out.
    pub server_stops: u64,
    pub approved_once: u64,
    pub undelivered: u64,
    refusals: [u64; Refusal::ALL.len()],
}

impl SessionLog {
    fn new(r: &AuditRecord) -> Self {
        Self {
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
            export_decisions: Vec::new(),
            mcp_refusals: Vec::new(),
            undecided: Vec::new(),
            hook_evidence: "not recorded",
            hook_closure: None,
            unprotected_mcp_starts: 0,
            server_stops: 0,
            approved_once: 0,
            undelivered: 0,
            refusals: [0; Refusal::ALL.len()],
        }
    }

    /// How many actions of the whole session were refused for this cause.
    pub fn refused(&self, why: Refusal) -> u64 {
        self.refusals[why as usize]
    }

    pub fn to_json(&self) -> Value {
        let sources: Vec<Value> = self.sources.iter().map(SourceEvent::to_json).collect();
        json!({
            "session_id": self.id, "started_at": self.first_at, "last_event_at": self.last_at,
            "events": self.events, "ended": self.ended,
            "untrusted_sources": untrusted_only(&sources),
            "trusted_read_count": self.trusted_reads,
            "observed_sources": sources,
            "observed_sources_total": self.sources_total,
            "decisions": self.decisions.iter().map(|d| d.to_json()).collect::<Vec<_>>(),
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
        let integrity = self.refused(Refusal::GatesClosed) + self.refused(Refusal::HookRecord);
        let unsupervised = self.refused(Refusal::Unsupervised);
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
                // Never a gate closure, even if the record names one: only an invalidated session has one.
                None,
                format!("this session's hook evidence is incomplete{because}. What happened in the unfinished part is UNKNOWN."),
            ),
            "not recorded" => add(
                "gates_closed_refusals",
                integrity,
                None,
                format!("{integrity} event(s) show closed session gates or failed hook evidence. No policy rule decided these, and no session verdict is recorded."),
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
            unsupervised,
            None,
            format!("{unsupervised} MCP call(s) were refused: the proxy had no usable evaluation record. If the client did not run under `taintlock run`, start it there."),
        );
        add(
            "mcp_unprotected",
            self.unprotected_mcp_starts,
            None,
            format!("{} MCP proxy start(s) with --allow-unsupervised-no-protection. The external_write and exec tools behind them were NOT gated, and calls to them are not recorded here, so what they did is UNKNOWN.", self.unprotected_mcp_starts),
        );
        found
    }

    /// Compare the proxy record `r` with the refusals that the supervisor already recorded. Each
    /// refusal explains one copy, whatever was recorded in between. A proxy that had no evaluation
    /// record repeats nothing: its refusal stands alone.
    ///
    /// A digest takes the latest refusal that carries it, which leaves the earlier ones to the
    /// records without a digest, since those can only copy what was recorded before them.
    fn proxy_row(&mut self, r: &AuditRecord) -> ProxyRow {
        let text = |key: &str| r.details[key].as_str().filter(|t| !t.is_empty());
        if r.surface != AuditSurface::Mcp || text("evaluation_record") == Some("unavailable") {
            return ProxyRow::Own;
        }
        let (Some(server), Some(tool)) = (text("server"), text("tool")) else {
            return ProxyRow::Own;
        };
        let Some(action) = text("action_sha256") else {
            return ProxyRow::Undecided {
                server: server.to_string(),
                tool: tool.to_string(),
            };
        };
        let exact = self.mcp_refusals.iter().rposition(|q| {
            q.server == server && q.tool == tool && q.action_sha256.as_deref() == Some(action)
        });
        match exact.map(|at| self.mcp_refusals.remove(at)) {
            Some(_) => ProxyRow::Copy,
            None => ProxyRow::Own,
        }
    }

    /// Match the proxy records without a digest, in recorded order, with the refusals that no
    /// digest has claimed. One that is left over is a refusal of its own and takes its place in the
    /// list. Call this once, after the last record of the log.
    fn settle(&mut self) {
        let mut own = Vec::new();
        for (server, tool, d) in std::mem::take(&mut self.undecided) {
            let earlier = self
                .mcp_refusals
                .iter()
                .position(|q| q.server == server && q.tool == tool && q.seq < d.seq);
            match earlier {
                Some(at) => {
                    self.mcp_refusals.remove(at);
                }
                None => {
                    self.count(&d);
                    own.push(d);
                }
            }
        }
        if !own.is_empty() {
            own.append(&mut self.decisions);
            own.sort_by_key(|d| d.seq);
            for d in own {
                keep(&mut self.decisions, d);
            }
        }
    }

    /// Add a decision to the running totals, whether or not the list has room for it.
    fn count(&mut self, d: &DecisionEvent) {
        self.decisions_total += 1;
        if let Some(why) = d.refusal() {
            self.refusals[why as usize] += 1;
        }
        self.server_stops += u64::from(d.category == MCP_SERVER_STOPPED);
        self.approved_once += u64::from(d.outcome == APPROVED_ONCE);
        self.undelivered += u64::from(d.outcome == NOT_DELIVERED);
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
            let reason = r.details["reason"].as_str();
            // A closure on any other verdict is inconsistent, so it is not repeated.
            self.hook_closure = match verdict {
                "invalidated" => reason.and_then(GateClosure::known_reason),
                "incomplete" if reason == Some(INCOMPLETE_REASON) => Some(INCOMPLETE_REASON),
                _ => None,
            };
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
                    (_, Some("hooks_invalidated")) => ENDED_INVALIDATED.to_string(),
                    (_, Some("hooks_incomplete")) => ENDED_INCOMPLETE.to_string(),
                    (_, Some("worker_error")) => ENDED_WORKER_ERROR.to_string(),
                    _ => ENDED_UNNAMED.to_string(),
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
                let proxy = kind == "mcp_sink_denied";
                let row = if proxy {
                    self.proxy_row(r)
                } else {
                    ProxyRow::Own
                };
                let exported = !(proxy
                    && self.export_decisions.last().is_some_and(|d| {
                        d.event_type == "taint_sink_denied"
                            && d.target == target
                            && d.method == method
                    }));
                if r.surface == AuditSurface::Mcp
                    && matches!(kind, "taint_sink_denied" | HELD_EVENT_TYPE)
                {
                    let name = |key: &str| text(key).filter(|n| !n.is_empty());
                    if let (Some(server), Some(tool)) = (name("target"), name("method")) {
                        self.mcp_refusals.push(McpRefusal {
                            seq: r.seq,
                            server,
                            tool,
                            action_sha256: text("action_sha256"),
                        });
                    }
                }
                let reason = text("reason");
                let d = Rc::new(DecisionEvent {
                    seq: r.seq,
                    timestamp: r.timestamp.clone(),
                    rule: recorded_rule(&r.details)
                        .unwrap_or_else(|| rule_for(kind, &surface, reason.as_deref())),
                    surface,
                    event_type: kind.to_string(),
                    outcome,
                    category: category_of(kind, &r.details),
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
                match row {
                    ProxyRow::Own => {
                        self.count(&d);
                        keep(&mut self.decisions, Rc::clone(&d));
                    }
                    ProxyRow::Copy => {}
                    ProxyRow::Undecided { server, tool } => {
                        self.undecided.push((server, tool, Rc::clone(&d)));
                    }
                }
                if exported {
                    keep(&mut self.export_decisions, d);
                }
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

pub(super) const APPROVED_ONCE: &str = "approved_once_in_session";
pub(super) const NOT_DELIVERED: &str = "approval_not_delivered";

fn outcome_of(event_type: &str, decision: AuditDecision) -> Option<&'static str> {
    Some(match (event_type, decision) {
        (HELD_EVENT_TYPE, _) => "held",
        ("taint_sink_approved_once", _) => APPROVED_ONCE,
        // Not a second refusal: it says what became of the approval before it.
        (UNDELIVERED_APPROVAL_EVENT, _) => NOT_DELIVERED,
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
                sessions.push(SessionLog::new(r));
                sessions.len() - 1
            });
            sessions[at].observe(r);
        });
        match chain {
            Err(_) => Self::Broken(path),
            Ok(report) => {
                sessions.iter_mut().for_each(SessionLog::settle);
                Self::Verified {
                    path,
                    records: report.record_count,
                    held,
                    sessions,
                }
            }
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
        let mut decisions = session.export_decisions.iter();
        let decision = decisions.find(|d| d.seq == event.seq)?.as_ref();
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

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::audit::OwaspTag;

    pub type Event = (AuditSurface, &'static str, AuditDecision, Value);

    pub fn deny(surface: AuditSurface, kind: &'static str, details: Value) -> Event {
        (surface, kind, AuditDecision::Deny, details)
    }

    pub fn record(session: &str, seq: u64, event: &Event) -> AuditRecord {
        let (surface, kind, decision, details) = event;
        AuditRecord {
            seq,
            timestamp: "2026-01-01T00:00:00.000000000Z".into(),
            session_id: session.into(),
            surface: *surface,
            event_type: (*kind).into(),
            owasp_tag: OwaspTag::None,
            decision: *decision,
            details: details.clone(),
            prev_hash: String::new(),
            entry_hash: String::new(),
        }
    }

    /// A log that verified, without the file behind it.
    pub fn verified(records: &[AuditRecord]) -> AuditLog {
        let mut sessions: Vec<SessionLog> = Vec::new();
        for r in records {
            if !sessions.iter().any(|s| s.id == r.session_id) {
                sessions.push(SessionLog::new(r));
            }
            let mut found = sessions.iter_mut();
            found.find(|s| s.id == r.session_id).unwrap().observe(r);
        }
        sessions.iter_mut().for_each(SessionLog::settle);
        AuditLog::Verified {
            path: PathBuf::new(),
            records: records.len() as u64,
            held: Vec::new(),
            sessions,
        }
    }

    fn log(events: &[Event]) -> SessionLog {
        let mut s = SessionLog::new(&record("sess_fictional", 0, &events[0]));
        for (seq, event) in events.iter().enumerate() {
            s.observe(&record("sess_fictional", seq as u64, event));
        }
        s.settle();
        s
    }

    fn refusals(s: &SessionLog) -> Vec<(Refusal, u64)> {
        let counted = Refusal::ALL.map(|why| (why, s.refused(why)));
        counted.into_iter().filter(|(_, n)| *n > 0).collect()
    }

    fn supervisor(server: &str, tool: &str, action: &str) -> Event {
        deny(
            AuditSurface::Mcp,
            "taint_sink_denied",
            json!({
                "target": server, "method": tool, "action_sha256": action.repeat(64),
                "pre_human_verdict": "deny", "policy_rule": "untrusted_sink_deny",
            }),
        )
    }

    fn proxy(server: &str, tool: &str, action: &str, evaluation: Value) -> Event {
        deny(
            AuditSurface::Mcp,
            "mcp_sink_denied",
            json!({
                "server": server, "tool": tool, "action_sha256": action.repeat(64),
                "evaluation_record": evaluation,
            }),
        )
    }

    #[test]
    fn a_proxy_record_repeats_at_most_one_matching_refusal() {
        let denied = || supervisor("abc", "tool", "a");
        let copy = || proxy("abc", "tool", "a", json!("supervisor"));
        let unavailable = |action| proxy("abc", "tool", action, json!("unavailable"));
        let boundary = || deny(AuditSurface::Http, "egress_denied", json!({}));
        let read = || {
            let details = json!({"source": "demo", "classification": "trusted"});
            (
                AuditSurface::Mcp,
                SOURCE_READ_EVENT,
                AuditDecision::Info,
                details,
            )
        };
        let mut untagged = copy();
        untagged.3 = json!({"server": "abc", "tool": "tool"});
        let mut elsewhere = copy();
        elsewhere.0 = AuditSurface::Shell;
        let mut shell = denied();
        shell.0 = AuditSurface::Shell;

        // (events, actions refused, of which without an evaluation record)
        let cases: Vec<(&str, Vec<Event>, u64, u64)> = vec![
            ("pair", vec![denied(), copy()], 1, 0),
            ("read between", vec![denied(), read(), copy()], 1, 0),
            ("decision between", vec![denied(), boundary(), copy()], 2, 0),
            ("older record", vec![denied(), untagged], 1, 0),
            (
                "interleaved",
                vec![
                    denied(),
                    supervisor("abc", "tool", "b"),
                    proxy("abc", "tool", "b", json!("supervisor")),
                    copy(),
                ],
                2,
                0,
            ),
            ("used once", vec![denied(), copy(), copy()], 2, 0),
            ("other action", vec![denied(), unavailable("b")], 2, 1),
            ("same action", vec![denied(), unavailable("a")], 2, 1),
            (
                "independent refusal after a real copy",
                vec![denied(), copy(), read(), unavailable("b")],
                2,
                1,
            ),
            (
                "digest differs",
                vec![denied(), proxy("abc", "tool", "b", json!("supervisor"))],
                2,
                0,
            ),
            (
                "tool differs",
                vec![denied(), proxy("abc", "other", "a", json!("supervisor"))],
                2,
                0,
            ),
            ("not an MCP copy", vec![denied(), elsewhere], 2, 0),
            ("not an MCP refusal", vec![shell, copy()], 2, 0),
            (
                "no names",
                vec![
                    supervisor("", "", "a"),
                    proxy("", "", "a", json!("supervisor")),
                ],
                2,
                0,
            ),
            ("alone", vec![unavailable("a"), unavailable("a")], 2, 2),
        ];
        for (name, events, total, unsupervised) in cases {
            let s = log(&events);
            assert_eq!(s.decisions_total, total, "{name}");
            assert_eq!(s.decisions.len() as u64, total, "{name}");
            assert_eq!(s.refused(Refusal::Unsupervised), unsupervised, "{name}");
            let sum: u64 = refusals(&s).iter().map(|(_, n)| n).sum();
            assert_eq!(sum, total, "{name}");
            let found = s.attention();
            assert_eq!(found.len() as u64, unsupervised.min(1), "{name}");
            if let Some(f) = found.first() {
                assert_eq!(f["code"], "mcp_unsupervised_refused");
                assert_eq!(f["count"], unsupervised);
                let text = f["text"].as_str().unwrap();
                assert!(text.contains("the proxy had no usable evaluation record"));
            }
        }

        // A handoff still lists what it always did.
        let s = log(&[denied(), unavailable("b"), boundary(), copy()]);
        let listed: Vec<u64> = s.export_decisions.iter().map(|d| d.seq).collect();
        assert_eq!(listed, [0, 2, 3]);
        let listed: Vec<u64> = s.decisions.iter().map(|d| d.seq).collect();
        assert_eq!(listed, [0, 1, 2]);
    }

    #[test]
    fn an_exact_digest_is_matched_before_a_record_without_one() {
        let a = || supervisor("abc", "tool", "a");
        let b = || supervisor("abc", "tool", "b");
        let copy = |action| proxy("abc", "tool", action, json!("supervisor"));
        let weak = |details| deny(AuditSurface::Mcp, "mcp_sink_denied", details);
        let tagged =
            || weak(json!({"server": "abc", "tool": "tool", "evaluation_record": "supervisor"}));
        let untagged = || weak(json!({"server": "abc", "tool": "tool"}));
        let unavailable =
            || weak(json!({"server": "abc", "tool": "tool", "evaluation_record": "unavailable"}));
        let empty = || proxy("abc", "tool", "", json!("supervisor"));
        let elsewhere = || weak(json!({"server": "abc", "tool": "other"}));

        // Whatever the weaker copy looks like and wherever it stands, the other refusal explains it.
        for weaker in [tagged(), untagged(), empty()] {
            for exact in ["a", "b"] {
                for copies in [[weaker.clone(), copy(exact)], [copy(exact), weaker.clone()]] {
                    let s = log(&[vec![a(), b()], copies.to_vec()].concat());
                    let seqs: Vec<u64> = s.decisions.iter().map(|d| d.seq).collect();
                    assert_eq!(seqs, [0, 1], "{copies:?}");
                    assert_eq!(s.decisions_total, 2, "{copies:?}");
                    assert_eq!(refusals(&s), [(Refusal::DenyRule, 2)], "{copies:?}");
                    // A handoff lists what it always did.
                    let seqs: Vec<u64> = s.export_decisions.iter().map(|d| d.seq).collect();
                    assert_eq!(seqs, [0, 1], "{copies:?}");
                }
            }
        }

        // (events, sequences listed as refusals)
        let cases: Vec<(&str, Vec<Event>, Vec<u64>)> = vec![
            ("one refusal", vec![a(), untagged(), copy("a")], vec![0, 1]),
            (
                "one refusal, reversed",
                vec![a(), copy("a"), untagged()],
                vec![0, 2],
            ),
            (
                "used once",
                vec![a(), b(), tagged(), untagged(), copy("a")],
                vec![0, 1, 3],
            ),
            (
                "only an earlier refusal",
                vec![a(), untagged(), copy("a"), b()],
                vec![0, 1, 3],
            ),
            (
                "same digest twice",
                vec![a(), untagged(), a(), copy("a")],
                vec![0, 2],
            ),
            (
                "other tool",
                vec![a(), b(), elsewhere(), copy("a")],
                vec![0, 1, 2],
            ),
            (
                "unavailable before",
                vec![a(), b(), unavailable(), untagged(), copy("a")],
                vec![0, 1, 2],
            ),
            (
                "unavailable after",
                vec![a(), b(), copy("a"), untagged(), unavailable()],
                vec![0, 1, 4],
            ),
            (
                "unavailable takes no free refusal",
                vec![a(), b(), unavailable(), copy("a")],
                vec![0, 1, 2],
            ),
        ];
        for (name, events, expected) in cases {
            let s = log(&events);
            let seqs: Vec<u64> = s.decisions.iter().map(|d| d.seq).collect();
            assert_eq!(seqs, expected, "{name}");
            assert_eq!(s.decisions_total, expected.len() as u64, "{name}");
            let sum: u64 = refusals(&s).iter().map(|(_, n)| n).sum();
            assert_eq!(sum, expected.len() as u64, "{name}");
            let unsupervised = u64::from(name.starts_with("unavailable"));
            assert_eq!(s.refused(Refusal::Unsupervised), unsupervised, "{name}");
        }

        // Another session accounts for nothing.
        let events = [a(), b(), untagged(), copy("a")];
        let records: Vec<AuditRecord> = (0..)
            .zip(["sess_1", "sess_2", "sess_1", "sess_1"])
            .zip(&events)
            .map(|((seq, session), event)| record(session, seq, event))
            .collect();
        let audit = verified(&records);
        let totals: Vec<u64> = audit.sessions().iter().map(|s| s.decisions_total).collect();
        assert_eq!(totals, [2, 1]);
    }

    #[test]
    fn a_record_settled_last_keeps_its_place_and_the_bound_of_the_list() {
        let weak = || {
            let details = json!({"server": "abc", "tool": "tool"});
            deny(AuditSurface::Mcp, "mcp_sink_denied", details)
        };
        let boundary = || deny(AuditSurface::Http, "egress_denied", json!({}));
        let held = (
            AuditSurface::Shell,
            HELD_EVENT_TYPE,
            AuditDecision::Prompt,
            json!({}),
        );
        for noise in [253, 254, 255, 600] {
            let mut events = vec![held.clone(), weak()];
            events.extend(vec![boundary(); noise]);
            events.push(weak());
            let s = log(&events);
            let last = events.len() as u64 - 1;
            assert_eq!(s.decisions_total, last + 1);
            assert_eq!(s.refused(Refusal::Unclassified), 2);
            assert_eq!(s.refused(Refusal::Boundary), noise as u64);
            // The hold, then the newest of the others in recorded order.
            let kept = (last + 1).min(MAX_EVENTS as u64);
            let expected: Vec<u64> = [0].into_iter().chain(last + 2 - kept..=last).collect();
            let seqs: Vec<u64> = s.decisions.iter().map(|d| d.seq).collect();
            assert_eq!(seqs, expected, "{noise}");
        }
    }

    #[test]
    fn only_evidence_of_a_supervisor_makes_a_proxy_refusal_a_policy_decision() {
        let of = |details: Value| {
            let s = log(&[deny(AuditSurface::Mcp, "mcp_sink_denied", details)]);
            (s.decisions[0].category, refusals(&s)[0].0)
        };
        let unexplained = (POLICY, Refusal::Unexplained);
        let unclassified = (OTHER, Refusal::Unclassified);
        for (details, expected) in [
            (json!({"evaluation_record": "supervisor"}), unexplained),
            (
                json!({"evaluation_record": "unavailable"}),
                (MCP_UNSUPERVISED, Refusal::Unsupervised),
            ),
            (json!({}), unclassified),
            (json!({"evaluation_record": null}), unclassified),
            (json!({"evaluation_record": "fictional"}), unclassified),
            (json!({"evaluation_record": 1}), unclassified),
            (
                json!({"evaluation_record": null, "pre_human_verdict": null, "policy_rule": null}),
                unclassified,
            ),
            (
                json!({"pre_human_verdict": "deny", "policy_rule": "untrusted_sink_deny"}),
                (POLICY, Refusal::DenyRule),
            ),
        ] {
            assert_eq!(of(details.clone()), expected, "{details}");
        }
    }

    /// One refusal for each cause, in the order of `Refusal::ALL`, then the conflicting records.
    pub fn one_of_each() -> Vec<(Refusal, Event)> {
        use AuditSurface::{Http, Mcp, Shell, Supervisor};
        let sink = |verdict: &str| {
            deny(
                Shell,
                "taint_sink_denied",
                json!({"pre_human_verdict": verdict}),
            )
        };
        let late = |details| deny(Shell, LATE_APPROVAL_EVENT, details);
        vec![
            (Refusal::DenyRule, sink("deny")),
            (Refusal::PromptRule, sink("prompt")),
            (
                Refusal::LateApproval,
                late(json!({"pre_human_verdict": "prompt"})),
            ),
            (
                Refusal::DenyOrPrompt,
                deny(Shell, "taint_sink_denied", json!({})),
            ),
            (
                Refusal::Unexplained,
                proxy("abc", "tool", "a", json!("supervisor")),
            ),
            (
                Refusal::GatesClosed,
                deny(
                    Http,
                    "egress_denied",
                    json!({"reason": GateClosure::AuditFailed.as_str()}),
                ),
            ),
            (
                Refusal::HookRecord,
                deny(Supervisor, "hook_orphan_completion", json!({})),
            ),
            (
                Refusal::Unsupervised,
                proxy("abc", "tool", "a", json!("unavailable")),
            ),
            (Refusal::Boundary, deny(Http, "egress_denied", json!({}))),
            (
                Refusal::Unclassified,
                (Mcp, "fictional_kill", AuditDecision::Kill, json!({})),
            ),
            // The policy allowed it, and yet it was refused.
            (Refusal::Unexplained, sink("allow")),
            // The category decides before the late approval does.
            (
                Refusal::GatesClosed,
                late(json!({"policy_rule": GATES_CLOSED_RULE, "pre_human_verdict": "deny"})),
            ),
            (
                Refusal::HookRecord,
                deny(Shell, "hook_unsandboxed_shell", json!({})),
            ),
            (
                Refusal::HookRecord,
                deny(Supervisor, "hook_call_conflict", json!({})),
            ),
        ]
    }

    #[test]
    fn every_refusal_has_exactly_one_cause() {
        let all = one_of_each();
        for (i, why) in Refusal::ALL.into_iter().enumerate() {
            assert_eq!(why as usize, i);
            assert_eq!(all[i].0, why);
        }
        for (why, event) in &all {
            assert_eq!(refusals(&log(&[event.clone()])), [(*why, 1)], "{event:?}");
        }
        // Denials that refuse no action have no cause.
        let none = [
            INVALIDATED_EVENT,
            INCOMPLETE_EVENT,
            UNDELIVERED_APPROVAL_EVENT,
            "mcp_schema_pin_denied",
        ];
        let mut events: Vec<Event> = all.iter().map(|(_, event)| event.clone()).collect();
        events.extend(none.map(|kind| deny(AuditSurface::Supervisor, kind, json!({}))));
        let s = log(&events);
        let sum: u64 = refusals(&s).iter().map(|(_, n)| n).sum();
        assert_eq!(sum, all.len() as u64);
        assert_eq!(s.decisions_total, sum + none.len() as u64);
        assert_eq!((s.server_stops, s.undelivered), (1, 1));
    }

    #[test]
    fn eviction_changes_no_total() {
        let approved = (
            AuditSurface::Shell,
            "taint_sink_approved_once",
            AuditDecision::Allow,
            json!({}),
        );
        let mut events = vec![approved];
        events.extend(one_of_each().into_iter().map(|(_, event)| event));
        let early = events.len() - 1;
        for noise in [255, 256, 257, 600] {
            let mut events = events.clone();
            events.extend(vec![
                deny(AuditSurface::Http, "egress_denied", json!({}));
                noise
            ]);
            events.push(deny(
                AuditSurface::Shell,
                UNDELIVERED_APPROVAL_EVENT,
                json!({}),
            ));
            let s = log(&events);
            assert_eq!(s.decisions.len(), MAX_EVENTS);
            assert_eq!(s.decisions_total, events.len() as u64);
            let sum: u64 = refusals(&s).iter().map(|(_, n)| n).sum();
            assert_eq!(sum, (early + noise) as u64);
            assert_eq!(s.refused(Refusal::Boundary), 1 + noise as u64);
            assert_eq!(s.refused(Refusal::HookRecord), 3);
            assert_eq!((s.approved_once, s.undelivered), (1, 1));
        }
    }

    #[test]
    fn the_detail_of_a_finding_is_a_gate_closure_or_null() {
        let closure = GateClosure::HookConfigChanged.as_str();
        for (kind, reason, detail, prose) in [
            (INVALIDATED_EVENT, closure, json!(closure), true),
            (INVALIDATED_EVENT, INCOMPLETE_REASON, Value::Null, false),
            (INVALIDATED_EVENT, "fictional", Value::Null, false),
            (INCOMPLETE_EVENT, INCOMPLETE_REASON, Value::Null, true),
            (INCOMPLETE_EVENT, "fictional", Value::Null, false),
        ] {
            let s = log(&[deny(
                AuditSurface::Supervisor,
                kind,
                json!({"reason": reason}),
            )]);
            let found = s.attention();
            assert_eq!(found.len(), 1);
            assert_eq!(found[0]["detail"], detail, "{kind} {reason}");
            let text = found[0]["text"].as_str().unwrap();
            assert_eq!(text.contains(reason), prose, "{kind} {reason}");
        }
    }
}
