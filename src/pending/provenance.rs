//! Read-only provenance extracted from a verified audit chain.
//!
//! Everything here reports what the log recorded and in which order. The taint rule is
//! session-wide, so an observed source is never presented as the cause of a decision.
use super::*;
use crate::audit::{scan_audit_reader, AuditDecision, AuditRecord, AuditVerificationReport};
use crate::hook_policy::{INCOMPLETE_EVENT, INVALIDATED_EVENT, VERIFIED_EVENT};
use crate::provenance::{HOOK_CHANNEL, READ_INTENT_LABEL, READ_INTENT_STAGE, SOURCE_READ_EVENT};
use crate::taint::{
    GateClosure, GATES_CLOSED_RULE, LATE_APPROVAL_EVENT, UNDELIVERED_APPROVAL_EVENT,
};
use std::io::Seek;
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
        "mcp_rug_pull_killed"
        | "mcp_schema_pin_denied"
        | "mcp_oversized_response_killed"
        | "mcp_malformed_message_killed" => MCP_SERVER_STOPPED,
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

/// Every reason that closes the gates of a session.
pub(super) const CLOSURES: [GateClosure; 6] = [
    GateClosure::AwaitingSessionStart,
    GateClosure::SessionStartMissing,
    GateClosure::AuditFailed,
    GateClosure::OrphanCompletion,
    GateClosure::HookConfigChanged,
    GateClosure::UnsandboxedShell,
];

/// Whether decision `d`, as JSON, is an incomplete verdict whose recorded reason names a gate
/// closure. Only an invalidated session has one, so that reason does not explain the verdict.
pub(super) fn has_foreign_reason(d: &Value) -> bool {
    d["event_type"] == INCOMPLETE_EVENT
        && d["reason"]
            .as_str()
            .is_some_and(|reason| CLOSURES.iter().any(|c| reason.contains(c.as_str())))
}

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

/// What the log says about the refused calls of one MCP tool, as far as it takes to tell the copies
/// of the proxy from refusals of their own. A fixed size for each record, never its row.
#[derive(Default)]
struct McpCalls {
    /// Refusals in the record of the supervisor that no digest has claimed, in recorded order. Each
    /// has its sequence and a hash of its action digest.
    refusals: Vec<(u64, Option<[u8; 32]>)>,
    /// Proxy records without a digest, in recorded order. Each one can still copy a refusal before
    /// it: the one at index `i` comes after more than `i` of `refusals`.
    weak: Vec<(u64, Option<Refusal>)>,
}

impl McpCalls {
    /// Take a proxy record without a digest. False if every refusal so far already explains
    /// another one. A later digest can only claim more of them, so that answer is final.
    fn defer(&mut self, seq: u64, why: Option<Refusal>) -> bool {
        let free = self.weak.len() < self.refusals.len();
        if free {
            self.weak.push((seq, why));
        }
        free
    }

    /// Let a proxy record with this digest claim the latest refusal that carries it, which leaves
    /// the earlier ones to the records without a digest. `None` if there is no such refusal.
    /// Otherwise the record without a digest, if any, that has no refusal left to copy.
    fn claim(&mut self, digest: [u8; 32]) -> Option<Option<(u64, Option<Refusal>)>> {
        let carries = |(_, known): &(u64, Option<[u8; 32]>)| *known == Some(digest);
        let mut before = self.refusals.iter().rposition(carries)?;
        let (seq, _) = self.refusals.remove(before);
        for i in self.weak.partition_point(|(s, _)| *s < seq)..self.weak.len() {
            let earlier = |(s, _): &&(u64, _)| *s < self.weak[i].0;
            before += self.refusals[before..].iter().take_while(earlier).count();
            if before <= i {
                return Some(Some(self.weak.remove(i)));
            }
        }
        Some(None)
    }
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
    /// The refused MCP calls that a later proxy record may still copy, by server and tool.
    mcp_calls: BTreeMap<(String, String), McpCalls>,
    /// The latest proxy records that turned out to be refusals of their own only after they had
    /// been read. They are counted, and `complete` adds their rows to `decisions`.
    late: Vec<u64>,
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
            mcp_calls: BTreeMap::new(),
            late: Vec::new(),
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
            format!("{} MCP server stop(s): a tools/list that no longer matched its pin, a refused first pin, an oversized response, or a malformed message. Inspect the change before you pin again.", self.server_stops),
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

    /// Whether decision `d` of record `r` counts, or is the proxy's copy of a refusal that the
    /// supervisor already recorded. Each refusal explains one copy, whatever was recorded in
    /// between. A digest finds its match first. A record without one can only copy a refusal that
    /// no digest claims, so it may turn into a refusal of its own later on. A proxy that had no
    /// evaluation record repeats nothing: its refusal stands alone.
    fn is_own(&mut self, r: &AuditRecord, d: &DecisionEvent) -> bool {
        let text = |key: &str| r.details[key].as_str().filter(|t| !t.is_empty());
        let (proxy, names) = match r.event_type.as_str() {
            "mcp_sink_denied" if text("evaluation_record") != Some("unavailable") => {
                (true, (text("server"), text("tool")))
            }
            "taint_sink_denied" | HELD_EVENT_TYPE => (false, (text("target"), text("method"))),
            _ => return true,
        };
        let (AuditSurface::Mcp, (Some(server), Some(tool))) = (r.surface, names) else {
            return true;
        };
        let names = (server.to_string(), tool.to_string());
        let digest = text("action_sha256").map(|t| Sha256::digest(t).into());
        if !proxy {
            let calls = self.mcp_calls.entry(names).or_default();
            calls.refusals.push((r.seq, digest));
            return true;
        }
        let Some(calls) = self.mcp_calls.get_mut(&names) else {
            return true;
        };
        let Some(digest) = digest else {
            return !calls.defer(r.seq, d.refusal());
        };
        let Some(left_over) = calls.claim(digest) else {
            return true;
        };
        if calls.refusals.is_empty() {
            self.mcp_calls.remove(&names);
        }
        if let Some((seq, why)) = left_over {
            self.decisions_total += 1;
            if let Some(why) = why {
                self.refusals[why as usize] += 1;
            }
            let at = self.late.partition_point(|s| *s < seq);
            self.late.insert(at, seq);
            // The list has no room for more of them either.
            if self.late.len() > MAX_EVENTS {
                self.late.remove(0);
            }
        }
        false
    }

    /// After the last record: forget the calls, and the late records that a full list has already
    /// moved past.
    fn settle(&mut self) {
        self.mcp_calls = BTreeMap::new();
        let oldest = self.decisions.iter().find(|d| d.outcome != "held");
        if let Some(d) = oldest.filter(|_| self.decisions.len() == MAX_EVENTS) {
            self.late.retain(|seq| *seq > d.seq);
        }
    }

    /// Put late rows in their place in the list.
    fn insert(&mut self, mut rows: Vec<Rc<DecisionEvent>>) {
        rows.append(&mut self.decisions);
        rows.sort_by_key(|d| d.seq);
        for d in rows {
            keep(&mut self.decisions, d);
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
            // Never a decision, whatever the record calls itself.
            SOURCE_READ_EVENT
            | "mcp_untrusted_read"
            | "taint_marked_untrusted"
            | "taint_marked_sensitive" => {}
            kind => {
                if let Some(outcome) = outcome_of(kind, r.decision) {
                    self.decide(r, outcome);
                }
            }
        }
        self.follow_sources(r);
    }

    fn decide(&mut self, r: &AuditRecord, outcome: &'static str) {
        let d = Rc::new(self.row(r, outcome));
        if self.is_own(r, &d) {
            self.count(&d);
            keep(&mut self.decisions, Rc::clone(&d));
        }
        // The supervisor and the MCP proxy both log one refused MCP call.
        let repeats = |last: &Rc<DecisionEvent>| {
            last.event_type == "taint_sink_denied"
                && last.target == d.target
                && last.method == d.method
        };
        if d.event_type != "mcp_sink_denied" || !self.export_decisions.last().is_some_and(repeats) {
            keep(&mut self.export_decisions, d);
        }
    }

    /// The row of a decision, given the sources recorded before it.
    fn row(&self, r: &AuditRecord, outcome: &'static str) -> DecisionEvent {
        let kind = r.event_type.as_str();
        let text = |key: &str| r.details[key].as_str().map(str::to_string);
        let surface = tag(&r.surface);
        let target = ["target", "host", "server"].into_iter().find_map(text);
        let method = ["method", "tool"].into_iter().find_map(text);
        let reason = text("reason");
        DecisionEvent {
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
            target: target.unwrap_or_default(),
            method: method.unwrap_or_default(),
            path: text("path").unwrap_or_default(),
            reason,
            source_seqs: self
                .sources
                .iter()
                .filter(|s| !s.cleared)
                .map(|s| s.seq)
                .collect(),
            trusted_reads: self.trusted_reads,
        }
    }

    /// Follow what a record does to the sources of the session.
    fn follow_sources(&mut self, r: &AuditRecord) {
        let text = |key: &str| r.details[key].as_str().map(str::to_string);
        match r.event_type.as_str() {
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
                    surface: tag(&r.surface),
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
            "taint_cleared_by_human" | "taint_cleared_by_admin" => {
                // Trusted reads never marked the session, so there is nothing to clear.
                for s in &mut self.sources {
                    s.cleared |= s.label != TRUSTED_OBSERVED;
                }
            }
            _ => {}
        }
    }
}

/// Settle every session, then give the late records their rows. That takes a second read of the same
/// records, which `read` does. It is rare: a proxy record without a digest must have lost its
/// refusal to one with a digest, and still be recent enough to be listed. False if a row is missing.
fn complete(
    sessions: &mut [SessionLog],
    read: impl FnOnce(&mut dyn FnMut(&AuditRecord)) -> bool,
) -> bool {
    sessions.iter_mut().for_each(SessionLog::settle);
    // For each session with late records, a second log that only follows the sources.
    let mut again: BTreeMap<String, (Vec<u64>, Option<SessionLog>)> = sessions
        .iter()
        .filter(|s| !s.late.is_empty())
        .map(|s| (s.id.clone(), (s.late.clone(), None)))
        .collect();
    if again.is_empty() {
        return true;
    }
    let same = read(&mut |r| {
        let Some((late, log)) = again.get_mut(&r.session_id) else {
            return;
        };
        let log = log.get_or_insert_with(|| SessionLog::new(r));
        if late.binary_search(&r.seq).is_ok() {
            if let Some(outcome) = outcome_of(&r.event_type, r.decision) {
                log.decisions.push(Rc::new(log.row(r, outcome)));
            }
        }
        log.follow_sources(r);
    });
    let mut found = true;
    for s in sessions {
        if let Some((late, log)) = again.remove(&s.id) {
            let rows = log.map(|log| log.decisions).unwrap_or_default();
            found &= rows.len() == late.len();
            s.insert(rows);
        }
    }
    same && found
}

/// Read the records of `first` again. A session may still be adding to the file, so this stops where
/// the first read did. False unless the chain verifies again with the same head.
fn read_again(
    mut file: &File,
    first: &AuditVerificationReport,
    each: &mut dyn FnMut(&AuditRecord),
) -> bool {
    let Ok(end) = file.stream_position() else {
        return false;
    };
    let chain = file
        .rewind()
        .map_err(TaintLockError::io_no_path)
        .and_then(|()| scan_audit_reader(io::BufReader::new(file.take(end)), each));
    chain.is_ok_and(|second| second.head_hash == first.head_hash)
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

/// What the audit file says. `Verified` is reached only if the whole chain checks out.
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
        let chain = scan_audit_reader(io::BufReader::new(&file), |r| {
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
                if !complete(&mut sessions, |each| read_again(&file, &report, each)) {
                    return Self::Broken(path);
                }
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
        assert!(complete(&mut sessions, |each| {
            records.iter().for_each(each);
            true
        }));
        AuditLog::Verified {
            path: PathBuf::new(),
            records: records.len() as u64,
            held: Vec::new(),
            sessions,
        }
    }

    fn log(events: &[Event]) -> SessionLog {
        let numbered = (0..).zip(events);
        let records: Vec<AuditRecord> = numbered
            .map(|(seq, event)| record("sess_fictional", seq, event))
            .collect();
        let AuditLog::Verified { mut sessions, .. } = verified(&records) else {
            unreachable!()
        };
        sessions.remove(0)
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
                "a digest after each weaker copy",
                vec![a(), b(), tagged(), copy("a"), tagged(), copy("b")],
                vec![0, 1, 2, 4],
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

    /// What the review has to find, worked out with the whole log at hand: first every digest claims
    /// the latest refusal that carries it, then every record without one takes the earliest refusal
    /// left before it. Returns the sequences listed and the number of decisions.
    fn expected(events: &[Event]) -> (Vec<u64>, u64) {
        let digest = |e: &Event| e.3["action_sha256"].as_str().map(str::to_string);
        let name = |e: &Event, keys: [&str; 2]| {
            keys.iter()
                .find_map(|k| e.3[*k].as_str())
                .map(str::to_string)
        };
        let tool = |e: &Event| name(e, ["method", "tool"]);
        let is_proxy =
            |e: &Event| e.1 == "mcp_sink_denied" && e.3["evaluation_record"] != "unavailable";
        let mut free = Vec::new();
        let mut own = vec![true; events.len()];
        for (i, e) in events.iter().enumerate() {
            if matches!(e.1, "taint_sink_denied" | HELD_EVENT_TYPE) {
                free.push(i);
            } else if is_proxy(e) && digest(e).is_some() {
                let same =
                    |q: &usize| tool(&events[*q]) == tool(e) && digest(&events[*q]) == digest(e);
                if let Some(at) = free.iter().rposition(same) {
                    free.remove(at);
                    own[i] = false;
                }
            }
        }
        for (i, e) in events.iter().enumerate() {
            if is_proxy(e) && digest(e).is_none() {
                let earlier = |q: &usize| *q < i && tool(&events[*q]) == tool(e);
                if let Some(at) = free.iter().position(earlier) {
                    free.remove(at);
                    own[i] = false;
                }
            }
        }
        let mut listed: Vec<usize> = Vec::new();
        let mut total = 0;
        for (i, e) in events.iter().enumerate() {
            if e.2 == AuditDecision::Info || !own[i] {
                continue;
            }
            total += 1;
            if listed.len() == MAX_EVENTS {
                let oldest = listed.iter().position(|q| events[*q].1 != HELD_EVENT_TYPE);
                listed.remove(oldest.unwrap_or(0));
            }
            listed.push(i);
        }
        (listed.into_iter().map(|i| i as u64).collect(), total)
    }

    fn assert_expected(events: &[Event]) {
        let s = log(events);
        let seqs: Vec<u64> = s.decisions.iter().map(|d| d.seq).collect();
        let kinds = || -> Vec<_> { events.iter().map(|e| (e.1, &e.3)).collect() };
        let (listed, total) = expected(events);
        assert_eq!(seqs, listed, "{:?}", kinds());
        assert_eq!(s.decisions_total, total, "{:?}", kinds());
        let refused: u64 = refusals(&s).iter().map(|(_, n)| n).sum();
        let held = |e: &&Event| e.1 == HELD_EVENT_TYPE;
        let held = events.iter().filter(held).count() as u64;
        assert_eq!(refused, total - held, "{:?}", kinds());
        // A row that was added last is the row that a handoff got while the log was read.
        for d in &s.decisions {
            if let Some(same) = s.export_decisions.iter().find(|e| e.seq == d.seq) {
                assert_eq!(d.to_json(), same.to_json());
                assert_eq!(d.trusted_reads, same.trusted_reads);
            }
        }
    }

    fn weak(tool: &str) -> Event {
        let details = json!({"server": "abc", "tool": tool, "evaluation_record": "supervisor"});
        deny(AuditSurface::Mcp, "mcp_sink_denied", details)
    }

    fn read_of(kind: &'static str, details: Value) -> Event {
        (AuditSurface::Mcp, kind, AuditDecision::Info, details)
    }

    #[test]
    fn copies_are_paired_as_if_the_whole_log_were_known() {
        let mut plain = supervisor("abc", "tool", "a");
        plain.3 = json!({"target": "abc", "method": "tool"});
        let mut held = supervisor("abc", "tool", "a");
        (held.1, held.2) = (HELD_EVENT_TYPE, AuditDecision::Prompt);
        let mut events = vec![
            supervisor("abc", "tool", "a"),
            supervisor("abc", "tool", "b"),
            plain,
            proxy("abc", "tool", "a", json!("supervisor")),
            proxy("abc", "tool", "b", json!("supervisor")),
            weak("tool"),
        ];
        let kinds = events.len();
        for len in 1..=4u32 {
            for mut n in 0..kinds.pow(len) {
                let mut log = Vec::new();
                for _ in 0..len {
                    log.push(events[n % kinds].clone());
                    n /= kinds;
                }
                assert_expected(&log);
            }
        }

        let mut state = 1u64;
        let mut next = |n: usize| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) as usize % n
        };
        for _ in 0..1_500 {
            let len = 5 + next(6);
            let log: Vec<Event> = (0..len).map(|_| events[next(kinds)].clone()).collect();
            assert_expected(&log);
        }

        // Longer logs, with other calls, reads, holds and eviction in between.
        events.extend([
            supervisor("abc", "other", "a"),
            proxy("abc", "other", "a", json!("supervisor")),
            weak("other"),
            proxy("abc", "tool", "a", json!("unavailable")),
            deny(AuditSurface::Http, "egress_denied", json!({})),
            read_of("taint_marked_untrusted", json!({"source": "demo"})),
            read_of(
                SOURCE_READ_EVENT,
                json!({"source": "demo", "classification": "trusted"}),
            ),
            held,
        ]);
        for _ in 0..60 {
            let mut log = Vec::new();
            for _ in 0..4 {
                // Each part of a log prefers one kind of record.
                let often = next(events.len());
                for _ in 0..next(300) + 1 {
                    let at = if next(2) == 0 {
                        often
                    } else {
                        next(events.len())
                    };
                    log.push(events[at].clone());
                }
            }
            assert_expected(&log);
        }
    }

    #[test]
    fn a_long_log_leaves_a_bounded_number_of_rows_in_memory() {
        let deferred = |s: &SessionLog| s.mcp_calls.values().map(|c| c.weak.len()).sum::<usize>();
        let observe = |events: &mut dyn Iterator<Item = Event>, check: &dyn Fn(&SessionLog)| {
            let mark = read_of("taint_marked_untrusted", json!({"source": "demo"}));
            let mut s = SessionLog::new(&record("sess_fictional", 0, &mark));
            for (seq, event) in (0..).zip(vec![mark; 64].into_iter().chain(events)) {
                s.observe(&record("sess_fictional", seq, &event));
                check(&s);
                // Every row is in one of these lists. Nothing else holds the sources of a decision.
                assert!(s.decisions.len() <= MAX_EVENTS);
                assert!(s.export_decisions.len() <= MAX_EVENTS);
                assert!(s.late.len() <= MAX_EVENTS);
            }
            s
        };
        let count = 3_600;

        // Nothing to copy: every record is settled at once, whatever number there is.
        let s = observe(&mut (0..count).map(|_| weak("tool")), &|s| {
            assert!(s.mcp_calls.is_empty() && s.late.is_empty());
        });
        assert_eq!(s.decisions_total, count);
        assert_eq!(s.refused(Refusal::Unexplained), count);

        // One refusal explains one record, so no more than that one waits.
        let mut events = (0..count).map(|_| weak("tool"));
        let first = supervisor("abc", "tool", "a");
        let s = observe(&mut std::iter::once(first).chain(&mut events), &|s| {
            assert!(deferred(s) <= 1 && s.late.is_empty());
        });
        assert_eq!(s.decisions_total, count);

        // Pairs with a digest leave nothing behind, and a claimed refusal frees its record.
        let mut events = (0..count).flat_map(|_| {
            [
                supervisor("abc", "tool", "a"),
                weak("tool"),
                proxy("abc", "tool", "a", json!("supervisor")),
            ]
        });
        let s = observe(&mut events, &|s| assert!(deferred(s) <= 1));
        assert!(s.mcp_calls.is_empty());
        assert_eq!(s.decisions_total, 2 * count);

        // Every record waits, then every one of them turns out to be a refusal of its own.
        let digest = |i: u64| format!("{i:064}");
        let of = |mut event: Event, i| {
            event.3["action_sha256"] = json!(digest(i));
            event
        };
        let events: Vec<Event> = (0..600)
            .map(|i| of(supervisor("abc", "tool", "a"), i))
            .chain((0..600).map(|_| weak("tool")))
            .chain((0..600).map(|i| of(proxy("abc", "tool", "a", json!("supervisor")), i)))
            .collect();
        let s = observe(&mut events.clone().into_iter(), &|_| {});
        assert!(s.mcp_calls.is_empty());
        assert_eq!((s.late.len(), s.decisions_total), (MAX_EVENTS, 1_200));
        assert_expected(&events);
    }

    /// Write `events` as an audit log with a valid chain.
    fn chained(path: &Path, events: &[Event]) {
        let mut prev = crate::audit::GENESIS_PREV_HASH.to_string();
        let mut text = String::new();
        for (seq, event) in (0..).zip(events) {
            let mut r = record("sess_fictional", seq, event);
            r.prev_hash = prev;
            r.entry_hash = crate::audit::compute_record_hash(&r).unwrap();
            text += &(serde_json::to_string(&r).unwrap() + "\n");
            prev = r.entry_hash;
        }
        fs::write(path, text).unwrap();
    }

    #[test]
    fn a_late_row_is_read_again_from_the_same_records() {
        let trusted = json!({"source": "demo", "classification": "trusted"});
        let mark = || read_of("taint_marked_untrusted", json!({"source": "demo"}));
        let clear = read_of("taint_cleared_by_human", json!({}));
        let mut events = vec![
            mark(),
            clear,
            read_of(SOURCE_READ_EVENT, trusted.clone()),
            mark(),
            supervisor("abc", "tool", "a"),
            weak("tool"),
            mark(),
            proxy("abc", "tool", "a", json!("supervisor")),
        ];
        // These push the trusted read out of the list of sources, but not out of the row.
        events.extend(vec![read_of(SOURCE_READ_EVENT, trusted); MAX_EVENTS]);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        chained(&path, &events);
        let audit = AuditLog::load(Some(&path));
        let s = &audit.sessions()[0];
        let rows: Vec<_> = s
            .decisions
            .iter()
            .map(|d| (d.seq, &d.source_seqs))
            .collect();
        assert_eq!(rows, [(1, &vec![0]), (4, &vec![2, 3]), (5, &vec![2, 3])]);
        assert_eq!(s.decisions[2].trusted_reads, 1);
        assert_eq!(s.decisions[2].event_type, "mcp_sink_denied");
        assert!(s.sources.iter().all(|source| source.seq != 2));

        // The second read ignores what was added after the first, and notices a change before it.
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let first = scan_audit_reader(io::BufReader::new(&file), |_| {}).unwrap();
        let end = file.metadata().unwrap().len();
        fs::write(&path, fs::read_to_string(&path).unwrap() + "{\"seq\":").unwrap();
        let mut seen = 0;
        assert!(read_again(&file, &first, &mut |_| seen += 1));
        assert_eq!(seen, events.len());
        events.pop();
        chained(&path, &events);
        (&file).seek(io::SeekFrom::Start(end)).unwrap();
        assert!(!read_again(&file, &first, &mut |_| {}));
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
