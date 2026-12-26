//! Supervisor side of the vendor hook integration.
//!
//! A hook tells the supervisor that a tool call is about to run. The supervisor alone decides what
//! the tool is, latches taint before the call may start, and answers only after the audit log holds
//! both records. A hook event is a statement by a process in the child tree: it can add taint, but
//! nothing here lets it remove taint or claim that a tool is harmless. A read the vendor never
//! reports cannot be seen here.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Mutex, MutexGuard};

use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::audit::{AuditDecision, AuditEvent, AuditLogger, AuditSurface, OwaspTag};
use crate::config::{McpServerConfig, TaintSinkClass, TaintSourceClass};
use crate::lockfile::sha256_hex;
use crate::provenance::{
    classify_tool_read, new_ref, Classification, HOOK_CHANNEL, ORPHAN_BASIS, PRETOOL_BASIS,
    PROVENANCE_SCHEMA, READ_INTENT_STAGE, SOURCE_READ_EVENT,
};
use crate::taint::{GateClosure, SinkAction, SinkEvaluation, SinkKind, TaintEngine};

/// Calls that were admitted and have no completion yet. A new call is refused at the limit.
pub const MAX_OUTSTANDING_CALLS: usize = 4096;
/// Finished and denied calls remembered to recognize a reused id.
const MAX_FINISHED_CALLS: usize = 16 * 1024;
const MAX_VENDOR_SESSIONS: usize = 256;
pub const MAX_ID_BYTES: usize = 256;
pub const MAX_TOOL_NAME_BYTES: usize = 128;

pub const SESSION_START_EVENT: &str = "hook_session_start";
pub const COMPLETED_EVENT: &str = "hook_tool_completed";
pub const DENIED_EVENT: &str = "hook_tool_denied";
pub const ORPHAN_EVENT: &str = "hook_orphan_completion";
pub const CONFLICT_EVENT: &str = "hook_call_conflict";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum HookVendor {
    Claude,
    Codex,
}

impl HookVendor {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookStartSource {
    Startup,
    Resume,
    Clear,
    Compact,
    Fork,
}

/// Receipt sent for a `SessionStart` hook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookSessionStart {
    pub vendor: HookVendor,
    /// Supervisor session the adapter believes it belongs to.
    pub session_id: String,
    pub vendor_session: String,
    pub source: HookStartSource,
}

/// One tool event. Commands, paths, URLs, prompts and results are never part of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookToolCall {
    pub vendor: HookVendor,
    pub session_id: String,
    pub vendor_session: String,
    #[serde(default)]
    pub turn: Option<String>,
    #[serde(default)]
    pub agent: Option<String>,
    pub tool_use_id: String,
    pub tool_name: String,
    #[serde(default)]
    pub remote_target: bool,
    #[serde(default)]
    pub review_only: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookDecision {
    Allow,
    Deny,
}

/// Sent only after every record of the event is in the audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookAck {
    pub session_id: String,
    pub event_ref: String,
    pub taint_state_seq: u64,
    pub untrusted_read: bool,
    pub decision: HookDecision,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HookRefusal {
    pub status: u16,
    pub reason: &'static str,
}

const fn refuse(status: u16, reason: &'static str) -> HookRefusal {
    HookRefusal { status, reason }
}

type HookResult<T> = std::result::Result<T, HookRefusal>;

// ---------------------------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------------------------

/// Tools whose result can carry text the operator did not write. Edits are included because they
/// return surrounding file content, and delegation because the delegate reads on its own.
const CLAUDE_READS: [&str; 10] = [
    "Read",
    "Glob",
    "Grep",
    "WebFetch",
    "WebSearch",
    "Edit",
    "Write",
    "NotebookEdit",
    "Agent",
    "Workflow",
];
/// `read_file` is a plain local function or the namespaced notes tool. The spelling of the latter
/// is not confirmed against a running build; any other spelling is unknown and therefore denied.
const CODEX_READS: [&str; 4] = ["apply_patch", "spawn_agent", "read_file", "notes.read_file"];
/// Every shell call counts as a read, whatever it runs. Parsing for `cat` or `curl` would miss
/// pipelines, redirects, scripts, interpreters and aliases, so false positives are accepted.
const CLAUDE_SHELLS: [&str; 2] = ["Bash", "PowerShell"];
const CODEX_SHELLS: [&str; 3] = ["Bash", "exec_command", "shell"];

/// Whether `name` is a built-in tool that is always marked, and the surface it belongs to.
pub fn native_read_surface(vendor: HookVendor, name: &str) -> Option<AuditSurface> {
    let (reads, shells): (&[&str], &[&str]) = match vendor {
        HookVendor::Claude => (&CLAUDE_READS, &CLAUDE_SHELLS),
        HookVendor::Codex => (&CODEX_READS, &CODEX_SHELLS),
    };
    if shells.contains(&name) {
        Some(AuditSurface::Shell)
    } else {
        reads.contains(&name).then_some(AuditSurface::Supervisor)
    }
}

/// Class and sink of a configured MCP tool before it runs. No response exists yet, so a tool
/// covered by resource rules is untrusted. A write or exec sink that only the server default
/// describes is not specified tightly enough to skip the mark.
pub fn classify_mcp_pretool(
    server: &McpServerConfig,
    tool: &str,
) -> (Classification, TaintSinkClass) {
    let mut class = classify_tool_read(server, tool, &Value::Null);
    let policy = server.tools.get(tool);
    let sink = policy.map_or(server.default_sink, |p| p.sink);
    if policy.is_none() && matches!(sink, TaintSinkClass::ExternalWrite | TaintSinkClass::Exec) {
        class.source = TaintSourceClass::Untrusted;
    }
    (class, sink)
}

struct ToolClass {
    surface: AuditSurface,
    untrusted: bool,
    basis: &'static str,
    policy_rule: String,
    /// Server and tool, for an MCP name.
    mcp: Option<(String, String)>,
    sink: Option<SinkKind>,
    /// Why the call must not run, whatever the taint state.
    denied: Option<&'static str>,
}

fn classify(
    engine: &TaintEngine,
    vendor: HookVendor,
    name: &str,
    enforced: bool,
) -> Option<ToolClass> {
    if let Some(surface) = native_read_surface(vendor, name) {
        return Some(ToolClass {
            surface,
            untrusted: true,
            basis: PRETOOL_BASIS,
            policy_rule: format!("hooks.{}.read_capable", vendor.as_str()),
            mcp: None,
            sink: None,
            denied: None,
        });
    }
    let rest = name.strip_prefix("mcp__")?;
    let mut configured = engine.mcp_servers().iter().filter_map(|server| {
        let tool = rest.strip_prefix(&server.name)?.strip_prefix("__")?;
        (!tool.is_empty()).then_some((server, tool))
    });
    // Names that fit two configured servers identify neither.
    let (Some((server, tool)), None) = (configured.next(), configured.next()) else {
        let (server, tool) = rest.split_once("__")?;
        if server.is_empty() || tool.is_empty() {
            return None;
        }
        return Some(ToolClass {
            surface: AuditSurface::Mcp,
            untrusted: true,
            basis: PRETOOL_BASIS,
            policy_rule: "mcp_servers".to_string(),
            mcp: Some((server.to_string(), tool.to_string())),
            sink: None,
            denied: enforced.then_some("MCP server is not in the policy"),
        });
    };
    let (class, sink) = classify_mcp_pretool(server, tool);
    let untrusted = class.is_untrusted();
    Some(ToolClass {
        surface: AuditSurface::Mcp,
        untrusted,
        basis: if untrusted {
            PRETOOL_BASIS
        } else {
            class.basis
        },
        policy_rule: class.policy_rule,
        mcp: Some((server.name.clone(), tool.to_string())),
        sink: match sink {
            TaintSinkClass::None | TaintSinkClass::LocalRead => None,
            TaintSinkClass::ExternalWrite => Some(SinkKind::McpExternalWrite),
            TaintSinkClass::Exec => Some(SinkKind::McpExec),
        },
        denied: None,
    })
}

// ---------------------------------------------------------------------------------------------
// Call ledger
// ---------------------------------------------------------------------------------------------

/// The engine, and with it the ledger, belongs to one supervisor session, which completes the key.
type CallKey = (String, Option<String>, Option<String>, String);

fn key_of(call: &HookToolCall) -> CallKey {
    (
        call.vendor_session.clone(),
        call.turn.clone(),
        call.agent.clone(),
        call.tool_use_id.clone(),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallState {
    Outstanding,
    Completed,
    Denied,
}

#[derive(Debug, Clone)]
struct Call {
    vendor: HookVendor,
    tool_name: String,
    flags: (bool, bool),
    event_ref: String,
    taint_state_seq: u64,
    untrusted: bool,
    sink: bool,
    state: CallState,
}

impl Call {
    fn same_as(&self, call: &HookToolCall) -> bool {
        self.vendor == call.vendor
            && self.tool_name == call.tool_name
            && self.flags == (call.remote_target, call.review_only)
    }
}

/// Which vendor sessions announced themselves and which calls are known.
#[derive(Debug, Default)]
pub struct HookLedger {
    required: Option<HookVendor>,
    sessions: BTreeSet<(HookVendor, String)>,
    calls: BTreeMap<CallKey, Call>,
    finished: VecDeque<CallKey>,
    outstanding: usize,
}

/// What the supervisor needs to judge a finished or running session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HookStatus {
    pub session_started: bool,
    /// Admitted calls without a completion. Their results may still have been used.
    pub outstanding: usize,
}

impl HookLedger {
    pub(crate) fn require(&mut self, vendor: HookVendor) {
        self.required = Some(vendor);
    }

    pub(crate) fn status(&self) -> HookStatus {
        HookStatus {
            session_started: !self.sessions.is_empty(),
            outstanding: self.outstanding,
        }
    }

    fn insert(&mut self, key: CallKey, call: Call) {
        if call.state == CallState::Outstanding {
            self.outstanding += 1;
        } else {
            self.remember_finished(key.clone());
        }
        self.calls.insert(key, call);
    }

    fn complete(&mut self, key: &CallKey) {
        if let Some(call) = self.calls.get_mut(key) {
            if call.state == CallState::Outstanding {
                call.state = CallState::Completed;
                self.outstanding -= 1;
                self.remember_finished(key.clone());
            }
        }
    }

    fn remember_finished(&mut self, key: CallKey) {
        self.finished.push_back(key);
        if self.finished.len() > MAX_FINISHED_CALLS {
            if let Some(oldest) = self.finished.pop_front() {
                self.calls.remove(&oldest);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Event handling
// ---------------------------------------------------------------------------------------------

/// Handles one event at a time. Holding the ledger lock for a whole event serializes events with
/// each other. A mark is latched under the engine lock that every sink decision reads, so a sink
/// is decided either before the mark, and thus before the call may start, or against it.
pub(crate) struct HookObserver<'a> {
    pub engine: &'a TaintEngine,
    pub audit: Option<&'a Mutex<AuditLogger>>,
    pub session_id: &'a str,
}

/// The audit log, locked so that the records of one event are adjacent. Any failure closes every
/// gate of the session, because later decisions could no longer be explained.
struct Recorder<'a> {
    engine: &'a TaintEngine,
    log: MutexGuard<'a, AuditLogger>,
    session_id: &'a str,
}

impl Recorder<'_> {
    fn append(
        &mut self,
        surface: AuditSurface,
        event_type: &str,
        decision: AuditDecision,
        details: Value,
    ) -> HookResult<()> {
        let owasp_tag = if decision == AuditDecision::Deny {
            OwaspTag::Asi01
        } else {
            OwaspTag::None
        };
        let written = self.log.append(AuditEvent {
            session_id: self.session_id.to_string(),
            surface,
            event_type: event_type.to_string(),
            owasp_tag,
            decision,
            details,
            timestamp: None,
        });
        written.map(|_| ()).map_err(|_| audit_failed(self.engine))
    }
}

fn audit_failed(engine: &TaintEngine) -> HookRefusal {
    engine.close_gates(GateClosure::AuditFailed);
    refuse(503, "audit unavailable")
}

/// Vendor ids are opaque labels. Anything but short printable ASCII is refused.
pub fn is_wire_id(id: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_graphic())
}

pub fn is_tool_name(name: &str) -> bool {
    (1..=MAX_TOOL_NAME_BYTES).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}

impl<'a> HookObserver<'a> {
    fn recorder(&self) -> HookResult<Recorder<'a>> {
        let log = self.audit.and_then(|audit| audit.lock().ok());
        match log {
            Some(log) => Ok(Recorder {
                engine: self.engine,
                log,
                session_id: self.session_id,
            }),
            None => Err(audit_failed(self.engine)),
        }
    }

    fn event_ref(&self) -> HookResult<String> {
        new_ref("hook").map_err(|_| audit_failed(self.engine))
    }

    /// Checks shared by every event: the right supervisor session, and one that is still valid.
    fn admit(&self, session_id: &str) -> HookResult<()> {
        if session_id != self.session_id {
            return Err(refuse(403, "hook belongs to another supervisor session"));
        }
        match self.engine.gate_closure() {
            Some(GateClosure::AuditFailed) => Err(refuse(503, "audit unavailable")),
            Some(closure) if closure.is_final() => Err(refuse(409, "session is invalidated")),
            _ => Ok(()),
        }
    }

    fn ack(&self, event_ref: String, seq: u64, decision: HookDecision) -> HookAck {
        HookAck {
            session_id: self.session_id.to_string(),
            event_ref,
            taint_state_seq: seq,
            untrusted_read: self.engine.is_untrusted(),
            decision,
        }
    }

    pub fn session_start(&self, start: &HookSessionStart) -> HookResult<HookAck> {
        self.admit(&start.session_id)?;
        if !is_wire_id(&start.vendor_session) {
            return Err(refuse(400, "malformed hook identifier"));
        }
        let mut ledger = self.engine.hook_ledger();
        if ledger.required.is_some_and(|v| v != start.vendor) {
            return Err(refuse(403, "unexpected hook vendor"));
        }
        let session = (start.vendor, start.vendor_session.clone());
        if ledger.sessions.len() >= MAX_VENDOR_SESSIONS && !ledger.sessions.contains(&session) {
            return Err(refuse(429, "too many vendor sessions"));
        }
        let event_ref = self.event_ref()?;
        self.recorder()?.append(
            AuditSurface::Supervisor,
            SESSION_START_EVENT,
            AuditDecision::Info,
            json!({
                "schema": PROVENANCE_SCHEMA,
                "channel": HOOK_CHANNEL,
                "stage": "session_started",
                "event_ref": event_ref,
                "vendor": start.vendor,
                "start_source": start.source,
                "vendor_session_sha256": sha256_hex(start.vendor_session.as_bytes()),
            }),
        )?;
        ledger.sessions.insert(session);
        self.engine.open_after_session_start();
        Ok(self.ack(event_ref, self.engine.revision(), HookDecision::Allow))
    }

    fn check_call(&self, call: &HookToolCall) -> HookResult<()> {
        self.admit(&call.session_id)?;
        let ids = [&call.vendor_session, &call.tool_use_id];
        let optional = [&call.turn, &call.agent];
        if !ids.into_iter().all(|id| is_wire_id(id))
            || !optional.into_iter().flatten().all(|id| is_wire_id(id))
            || !is_tool_name(&call.tool_name)
        {
            return Err(refuse(400, "malformed hook identifier"));
        }
        Ok(())
    }

    /// Runs before the tool. The mark comes first, then the records, then the answer.
    pub fn pre_tool(&self, call: &HookToolCall) -> HookResult<HookAck> {
        self.check_call(call)?;
        let mut ledger = self.engine.hook_ledger();
        let enforced = ledger.required.is_some();
        if ledger.required.is_some_and(|v| v != call.vendor) {
            return Err(refuse(403, "unexpected hook vendor"));
        }
        let session = (call.vendor, call.vendor_session.clone());
        if enforced && !ledger.sessions.contains(&session) {
            return Err(refuse(
                409,
                "no session start receipt for this vendor session",
            ));
        }

        let key = key_of(call);
        let known = ledger.calls.get(&key).cloned();
        if let Some(known) = &known {
            if !known.same_as(call) || known.state == CallState::Completed {
                self.recorder()?.append(
                    AuditSurface::Supervisor,
                    CONFLICT_EVENT,
                    AuditDecision::Deny,
                    json!({
                        "channel": HOOK_CHANNEL,
                        "event_ref": known.event_ref,
                        "target": call.vendor,
                        "method": call.tool_name,
                        "reason": "a tool call id was reused",
                    }),
                )?;
                return Err(refuse(409, "tool call id was reused"));
            }
            // An admitted sink is decided again, because taint may have been raised since.
            if !known.sink || known.state == CallState::Denied {
                if known.untrusted && !self.engine.is_untrusted() {
                    return Err(refuse(
                        409,
                        "taint was cleared after this call was admitted",
                    ));
                }
                let decision = match known.state {
                    CallState::Denied => HookDecision::Deny,
                    _ => HookDecision::Allow,
                };
                return Ok(self.ack(known.event_ref.clone(), known.taint_state_seq, decision));
            }
        } else if ledger.outstanding >= MAX_OUTSTANDING_CALLS {
            return Err(refuse(429, "too many outstanding tool calls"));
        }

        let class = classify(self.engine, call.vendor, &call.tool_name, enforced);
        let identity = format!("{}/{}", call.vendor.as_str(), call.tool_name);
        let marked = class.as_ref().filter(|c| c.untrusted).map(|c| {
            self.engine
                .mark_untrusted_read(c.surface, identity.as_str())
        });
        let seq = marked.unwrap_or_else(|| self.engine.revision());
        let event_ref = match &known {
            Some(known) => known.event_ref.clone(),
            None => self.event_ref()?,
        };
        let mut log = self.recorder()?;

        let mut denied = if class.is_none() {
            Some("tool is not recognized")
        } else if call.remote_target {
            Some("remote targets are not admitted")
        } else if call.review_only {
            Some("recorded reviews are not admitted")
        } else {
            class.as_ref().and_then(|c| c.denied)
        };
        if let Some(class) = &class {
            record_intent(&mut log, call, class, &identity, &event_ref, seq, marked)?;
            if let (Some(kind), None) = (class.sink, denied) {
                denied = self.decide_sink(&mut log, class, kind, &event_ref)?;
            }
        }
        // A gated sink already has its own decision record.
        let gated = denied == Some(GATED);
        if let Some(reason) = denied.filter(|_| !gated) {
            log.append(
                class
                    .as_ref()
                    .map_or(AuditSurface::Supervisor, |c| c.surface),
                DENIED_EVENT,
                AuditDecision::Deny,
                json!({
                    "channel": HOOK_CHANNEL,
                    "event_ref": event_ref,
                    "target": call.vendor,
                    "method": call.tool_name,
                    "reason": reason,
                }),
            )?;
        }
        drop(log);

        let (state, decision) = match denied {
            Some(_) => (CallState::Denied, HookDecision::Deny),
            None => (CallState::Outstanding, HookDecision::Allow),
        };
        // A repeated event does not change its call: the first copy may already have run.
        if known.is_none() {
            ledger.insert(
                key,
                Call {
                    vendor: call.vendor,
                    tool_name: call.tool_name.clone(),
                    flags: (call.remote_target, call.review_only),
                    event_ref: event_ref.clone(),
                    taint_state_seq: seq,
                    untrusted: marked.is_some(),
                    sink: class.as_ref().is_some_and(|c| c.sink.is_some()),
                    state,
                },
            );
        }
        Ok(self.ack(event_ref, seq, decision))
    }

    /// Decide an MCP write or exec from the current state. Nobody can be asked within a hook's
    /// deadline, so `prompt` refuses here too.
    fn decide_sink(
        &self,
        log: &mut Recorder<'_>,
        class: &ToolClass,
        kind: SinkKind,
        event_ref: &str,
    ) -> HookResult<Option<&'static str>> {
        let Some((server, tool)) = &class.mcp else {
            return Ok(Some("tool is not recognized"));
        };
        let action = SinkAction {
            surface: AuditSurface::Mcp,
            kind,
            target: server.clone(),
            method: tool.clone(),
            path: format!("mcp://{server}/{tool}"),
            summary: format!("MCP {server} tool '{tool}'"),
            payload_sha256: None,
        };
        let (record, evaluation) = self.engine.evaluate_sink_recorded(&action);
        let (event, decision, sha, reason, denied) = match evaluation {
            SinkEvaluation::Allow { action_sha256 } => (
                "taint_sink_allowed",
                AuditDecision::Allow,
                action_sha256,
                None,
                None,
            ),
            SinkEvaluation::Prompt {
                action_sha256,
                reason,
            }
            | SinkEvaluation::Deny {
                action_sha256,
                reason,
            } => (
                "taint_sink_denied",
                AuditDecision::Deny,
                action_sha256,
                Some(reason),
                Some(GATED),
            ),
        };
        log.append(
            AuditSurface::Mcp,
            event,
            decision,
            record.annotate(json!({
                "channel": HOOK_CHANNEL,
                "event_ref": event_ref,
                "target": action.target,
                "method": action.method,
                "path": action.path,
                "action_sha256": sha,
                "reason": reason,
            })),
        )?;
        Ok(denied)
    }

    /// Runs after the tool. It links a completion to its call and never lowers taint. A completion
    /// nobody announced means that a call ran without protection, which cannot be repaired.
    pub fn post_tool(&self, call: &HookToolCall) -> HookResult<HookAck> {
        self.check_call(call)?;
        let mut ledger = self.engine.hook_ledger();
        let key = key_of(call);
        let known = ledger.calls.get(&key).filter(|known| {
            known.vendor == call.vendor
                && known.tool_name == call.tool_name
                && known.state != CallState::Denied
        });
        let Some(known) = known.cloned() else {
            return Err(self.orphan(call));
        };
        if known.state == CallState::Outstanding {
            self.recorder()?.append(
                AuditSurface::Supervisor,
                COMPLETED_EVENT,
                AuditDecision::Info,
                json!({
                    "schema": PROVENANCE_SCHEMA,
                    "channel": HOOK_CHANNEL,
                    "stage": "tool_completed",
                    "event_ref": known.event_ref,
                    "tool_or_method": call.tool_name,
                }),
            )?;
            ledger.complete(&key);
        }
        Ok(self.ack(known.event_ref, known.taint_state_seq, HookDecision::Allow))
    }

    fn orphan(&self, call: &HookToolCall) -> HookRefusal {
        let identity = format!("{}/{}", call.vendor.as_str(), call.tool_name);
        let surface = AuditSurface::Supervisor;
        let seq = self.engine.mark_untrusted_read(surface, identity.as_str());
        self.engine.close_gates(GateClosure::OrphanCompletion);
        let recorded = self.event_ref().and_then(|event_ref| {
            let mut log = self.recorder()?;
            log.append(
                surface,
                SOURCE_READ_EVENT,
                AuditDecision::Info,
                json!({
                    "schema": PROVENANCE_SCHEMA,
                    "channel": HOOK_CHANNEL,
                    "stage": "completion_without_intent",
                    "event_ref": event_ref,
                    "source_identity": identity,
                    "tool_or_method": call.tool_name,
                    "classification": TaintSourceClass::Untrusted,
                    "basis": ORPHAN_BASIS,
                    "policy_rule": "hooks.orphan_completion",
                    "raised_state": true,
                    "policy_sha256": self.engine.policy_sha256(),
                    "taint_state_seq": seq,
                }),
            )?;
            log.append(
                surface,
                "taint_marked_untrusted",
                AuditDecision::Info,
                json!({
                    "source": identity, "taint_state_seq": seq,
                    "event_ref": event_ref, "channel": HOOK_CHANNEL,
                }),
            )?;
            log.append(
                surface,
                ORPHAN_EVENT,
                AuditDecision::Deny,
                json!({
                    "channel": HOOK_CHANNEL,
                    "event_ref": event_ref,
                    "target": call.vendor,
                    "method": call.tool_name,
                    "reason": "a tool completed without an admitted call; the session is invalidated",
                }),
            )
        });
        recorded.err().unwrap_or(refuse(
            409,
            "completion without an admitted call; session invalidated",
        ))
    }
}

const GATED: &str = "sink is gated";

/// Log the intent to read and, when it raised taint, the mark. The observation comes first, as on
/// every other channel, so that a replay can link the mark to it.
fn record_intent(
    log: &mut Recorder<'_>,
    call: &HookToolCall,
    class: &ToolClass,
    identity: &str,
    event_ref: &str,
    seq: u64,
    marked: Option<u64>,
) -> HookResult<()> {
    // The result of a trusted sink is a fixed acknowledgement, not a source.
    if marked.is_none() && class.sink.is_some() {
        return Ok(());
    }
    let source_class = if class.untrusted {
        TaintSourceClass::Untrusted
    } else {
        TaintSourceClass::Trusted
    };
    let mut details = json!({
        "schema": PROVENANCE_SCHEMA,
        "channel": HOOK_CHANNEL,
        "stage": READ_INTENT_STAGE,
        "event_ref": event_ref,
        "source_identity": identity,
        "tool_or_method": call.tool_name,
        "classification": source_class,
        "basis": class.basis,
        "policy_rule": class.policy_rule,
        "raised_state": marked.is_some(),
        "policy_sha256": log.engine.policy_sha256(),
        "taint_state_seq": seq,
    });
    if let Some((server, tool)) = &class.mcp {
        details["server"] = json!(server);
        details["tool"] = json!(tool);
    }
    log.append(
        class.surface,
        SOURCE_READ_EVENT,
        AuditDecision::Info,
        details,
    )?;
    if marked.is_none() {
        return Ok(());
    }
    log.append(
        class.surface,
        "taint_marked_untrusted",
        AuditDecision::Info,
        json!({
            "source": identity,
            "taint_state_seq": seq,
            "event_ref": event_ref,
            "channel": HOOK_CHANNEL,
            "stage": READ_INTENT_STAGE,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AuthMode, Config};

    fn engine() -> TaintEngine {
        TaintEngine::new(&Config::from_yaml_str(&Config::starter_yaml(AuthMode::ApiKey)).unwrap())
            .unwrap()
    }

    fn call(id: &str) -> HookToolCall {
        HookToolCall {
            vendor: HookVendor::Claude,
            session_id: "sess".into(),
            vendor_session: "vendor".into(),
            turn: None,
            agent: None,
            tool_use_id: id.into(),
            tool_name: "Read".into(),
            remote_target: false,
            review_only: false,
        }
    }

    #[test]
    fn outstanding_calls_are_bounded_and_completion_frees_a_place() {
        let dir = tempfile::tempdir().unwrap();
        let audit = Mutex::new(AuditLogger::open(dir.path().join("audit")).unwrap());
        let engine = engine();
        {
            let mut ledger = engine.hook_ledger();
            for n in 0..MAX_OUTSTANDING_CALLS {
                let call = call(&format!("filler-{n}"));
                ledger.insert(
                    key_of(&call),
                    Call {
                        vendor: call.vendor,
                        tool_name: call.tool_name.clone(),
                        flags: (false, false),
                        event_ref: "hook_fixture".into(),
                        taint_state_seq: 1,
                        untrusted: true,
                        sink: false,
                        state: CallState::Outstanding,
                    },
                );
            }
        }
        let observer = HookObserver {
            engine: &engine,
            audit: Some(&audit),
            session_id: "sess",
        };
        assert_eq!(
            observer.pre_tool(&call("one-more")).unwrap_err().status,
            429
        );
        observer.post_tool(&call("filler-0")).unwrap();
        assert!(observer.pre_tool(&call("one-more")).is_ok());
    }

    #[test]
    fn finished_calls_are_forgotten_oldest_first() {
        let mut ledger = HookLedger::default();
        for n in 0..=MAX_FINISHED_CALLS {
            let call = call(&n.to_string());
            ledger.insert(
                key_of(&call),
                Call {
                    vendor: call.vendor,
                    tool_name: call.tool_name.clone(),
                    flags: (false, false),
                    event_ref: String::new(),
                    taint_state_seq: 0,
                    untrusted: false,
                    sink: false,
                    state: CallState::Denied,
                },
            );
        }
        assert_eq!(ledger.calls.len(), MAX_FINISHED_CALLS);
        assert!(!ledger.calls.contains_key(&key_of(&call("0"))));
        assert_eq!(ledger.outstanding, 0);
    }

    #[test]
    fn without_an_audit_log_the_mark_stays_and_the_gates_close() {
        let engine = engine();
        let observer = HookObserver {
            engine: &engine,
            audit: None,
            session_id: "sess",
        };
        assert_eq!(observer.pre_tool(&call("a")).unwrap_err().status, 503);
        assert!(engine.is_untrusted());
        assert_eq!(engine.gate_closure(), Some(GateClosure::AuditFailed));
    }
}
