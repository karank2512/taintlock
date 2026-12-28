//! Supervisor side of the vendor hook integration.
//!
//! A hook tells the supervisor that a tool call is about to run. The supervisor alone decides what
//! the tool is, latches taint before the call may start, and answers only after the audit log holds
//! both records. A hook event is a statement by a process in the child tree: it can add taint, but
//! nothing here lets it remove taint or claim that a tool is harmless. A read the vendor never
//! reports cannot be seen here.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard};

use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::audit::{AuditDecision, AuditEvent, AuditLogger, AuditSurface, OwaspTag};
use crate::config::{McpServerConfig, TaintSinkClass, TaintSourceClass};
use crate::hook_adapter::HookEvent;
use crate::lockfile::{sha256_hex, validate_raw_sha256_hex};
use crate::provenance::{
    classify_tool_read, new_ref, Classification, HOOK_CHANNEL, ORPHAN_BASIS, PRETOOL_BASIS,
    PROVENANCE_SCHEMA, READ_INTENT_STAGE, RESUMED_BASIS, SOURCE_READ_EVENT,
};
use crate::taint::{GateClosure, SinkAction, SinkEvaluation, SinkKind, TaintEngine};

/// Calls that were admitted and have no completion yet. A new call is refused at the limit.
pub const MAX_OUTSTANDING_CALLS: usize = 4096;
/// Calls a session may announce in total. No call is ever forgotten, because a forgotten id could
/// be used again unnoticed. New calls are refused once the ledger is full.
pub const MAX_SESSION_CALLS: usize = 64 * 1024;
const MAX_VENDOR_SESSIONS: usize = 256;
pub const MAX_ID_BYTES: usize = 256;
pub const REQUEST_ID_BYTES: usize = 16;
pub const MAX_TOOL_NAME_BYTES: usize = 128;

pub const SESSION_START_EVENT: &str = "hook_session_start";
/// A call of a planning tool, which is allowed and not a read.
pub const ADMITTED_EVENT: &str = "hook_tool_admitted";
pub const COMPLETED_EVENT: &str = "hook_tool_completed";
pub const FAILED_EVENT: &str = "hook_tool_failed";
pub const DENIED_EVENT: &str = "hook_tool_denied";
pub const ORPHAN_EVENT: &str = "hook_orphan_completion";
pub const CONFLICT_EVENT: &str = "hook_call_conflict";
pub const VERIFIED_EVENT: &str = "hook_session_verified";
pub const INCOMPLETE_EVENT: &str = "hook_session_incomplete";
pub const INVALIDATED_EVENT: &str = "hook_session_invalidated";
pub const SINK_REFUSED_EVENT: &str = "hook_sink_refused";
pub const UNSANDBOXED_EVENT: &str = "hook_unsandboxed_shell";

/// Channel of a receiver's question, so that its records are never taken for a hook's report.
pub const RECEIVER_CHANNEL: &str = "hook_receiver";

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

/// The operation a hook request asks for. An answer names it again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookOp {
    ObserveHookSessionStart,
    ObserveHookRead,
    ObserveHookSkillShell,
    ObserveHookPostTool,
}

impl HookOp {
    /// The event an answer names. A failure ends a call too, so its answer names `PostToolUse`.
    pub fn event(self) -> HookEvent {
        match self {
            Self::ObserveHookSessionStart => HookEvent::SessionStart,
            Self::ObserveHookRead => HookEvent::PreToolUse,
            Self::ObserveHookSkillShell => HookEvent::PreSkillShellCommand,
            Self::ObserveHookPostTool => HookEvent::PostToolUse,
        }
    }
}

/// How the vendor says a call ended. It comes from the child tree and says nothing about which
/// bytes were produced or delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookOutcome {
    Completed,
    Failed,
    Interrupted,
}

/// Receipt sent for a `SessionStart` hook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookSessionStart {
    /// Fresh random value of one adapter process, which its answer must repeat.
    pub request_id: String,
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
    /// Fresh random value of one adapter process, which its answer must repeat.
    pub request_id: String,
    pub vendor: HookVendor,
    pub session_id: String,
    pub vendor_session: String,
    #[serde(default)]
    pub turn: Option<String>,
    #[serde(default)]
    pub agent: Option<String>,
    pub tool_use_id: String,
    pub tool_name: String,
    /// The MCP server the vendor says the tool belongs to, apart from the tool name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_server: Option<String>,
    /// Optional SHA-256 digest of decoded payload text for fixed-schema MCP sinks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_sha256: Option<String>,
    #[serde(default)]
    pub remote_target: bool,
    #[serde(default)]
    pub review_only: bool,
    /// Present exactly when the tool has ended.
    #[serde(default)]
    pub outcome: Option<HookOutcome>,
    /// The call asks to run outside the vendor's sandbox, or reports that it did. Never the command.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unsandboxed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookDecision {
    Allow,
    Deny,
}

/// Sent only after every record of the event is in the audit log. It repeats what identifies the
/// request, so that an answer to another request is not taken for it. That does not authenticate
/// the sender: every process of the session holds the same token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookAck {
    pub request_id: String,
    pub op: HookOp,
    pub event: HookEvent,
    pub session_id: String,
    pub event_ref: String,
    /// Taint state revision at the moment of the answer.
    pub taint_state_seq: u64,
    /// Whether the session was tainted at that moment.
    pub untrusted_read: bool,
    /// Whether this call counts as an untrusted read.
    pub read_marked: bool,
    pub decision: HookDecision,
    /// The call was refused because it asks to run outside the sandbox. Compose mode only.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unsandboxed: bool,
}

/// The whole answer to an accepted hook request. It shares no field but `status` with the answers
/// of other operations, and neither accepts a field of the other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookReply {
    pub status: u16,
    pub hook: HookAck,
}

/// One delivery that reached a receiver, which asks to use up the admitted call it belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookSinkRequest {
    /// Fresh random value of this delivery, repeated in its answer and in its audit record.
    pub request_id: String,
    pub session_id: String,
    /// The one open call the receiver found for this delivery.
    pub event_ref: String,
    /// Taint state revision the receiver saw that call admitted at.
    pub expected_revision: u64,
    /// The operation, with the digest of its payload.
    pub action: SinkAction,
    /// SHA-256 of the whole request body as it arrived.
    pub body_digest: String,
}

/// Answer to a [`HookSinkRequest`], allowed or not. It repeats what identifies the request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookSinkAck {
    pub request_id: String,
    pub session_id: String,
    pub event_ref: String,
    /// Taint state revision of the decision.
    pub revision: u64,
    pub allow: bool,
    pub reason: Option<String>,
}

/// The whole answer to a [`HookSinkRequest`]. As with [`HookReply`], no other answer has its shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookSinkReply {
    pub status: u16,
    pub hook_sink: HookSinkAck,
}

impl HookSinkReply {
    pub(crate) fn new(ask: &HookSinkRequest, revision: u64, refusal: Option<HookRefusal>) -> Self {
        Self {
            status: refusal.map_or(200, |refusal| refusal.status),
            hook_sink: HookSinkAck {
                request_id: ask.request_id.clone(),
                session_id: ask.session_id.clone(),
                event_ref: ask.event_ref.clone(),
                revision,
                allow: refusal.is_none(),
                reason: refusal.map(|refusal| refusal.reason.to_string()),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HookRefusal {
    pub status: u16,
    pub reason: &'static str,
}

pub(crate) const fn refuse(status: u16, reason: &'static str) -> HookRefusal {
    HookRefusal { status, reason }
}

type HookResult<T> = std::result::Result<T, HookRefusal>;

// ---------------------------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------------------------

/// What a vendor's own tool is, and with that what happens to a call of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuiltinClass {
    /// Every shell call counts as a read, whatever it runs. Parsing for `cat` or `curl` would miss
    /// pipelines, redirects, scripts, interpreters and aliases, so false positives are accepted.
    Shell,
    /// Reads or edits one file. An edit returns the content around it.
    LocalFile,
    /// Searches many files.
    LocalSweep,
    NetworkRead,
    /// The delegate reads on its own.
    Delegation,
    /// Its input is written by the model. It returns the model's own earlier text, the operator's
    /// answer or descriptions of tools. The only class that is allowed without a mark.
    Planning,
    /// Loads instructions whose shell lines run without `PreToolUse`. Refused until a live run shows
    /// that `disableSkillShellExecution` keeps them off.
    Skill,
    /// Reaches an MCP server without its name in the tool name. The server is in the tool's input,
    /// which the adapter does not send, so the policy cannot be asked about it.
    McpResource,
    /// Known, and refused for this reason.
    Denied(&'static str),
}

impl BuiltinClass {
    /// Whether a call counts as an untrusted read. A refused one does, in case the client runs it
    /// all the same.
    pub fn is_marked(self) -> bool {
        self != Self::Planning
    }

    /// Why a call must not run, whatever the taint state and the policy.
    pub fn refusal(self) -> Option<&'static str> {
        match self {
            Self::Skill => Some("skills are not admitted"),
            Self::McpResource => Some("the MCP server of this call is not known"),
            Self::Denied(reason) => Some(reason),
            Self::Shell
            | Self::LocalFile
            | Self::LocalSweep
            | Self::NetworkRead
            | Self::Delegation
            | Self::Planning => None,
        }
    }

    fn surface(self) -> AuditSurface {
        match self {
            Self::Shell => AuditSurface::Shell,
            _ => AuditSurface::Supervisor,
        }
    }
}

const RUNS_CODE: BuiltinClass =
    BuiltinClass::Denied("the tool can run code that no shell hook reports");
const OUTWARD: BuiltinClass =
    BuiltinClass::Denied("the tool can reach outside the session or outlive it");
const ONBOARDING: BuiltinClass = BuiltinClass::Denied("the tool is not needed in this session");

/// Every built-in tool of Claude Code 2.1.353 that somebody classified. A name that is missing here
/// is refused and marked. The names come from the client's type list, from strings in its binary and
/// from tools it was seen to offer. No live session was recorded, so those with a comment are
/// UNVERIFIED as names a hook reports.
pub const CLAUDE_BUILTINS: &[(&str, BuiltinClass)] = &[
    ("Read", BuiltinClass::LocalFile),
    ("Edit", BuiltinClass::LocalFile),
    ("Write", BuiltinClass::LocalFile),
    ("NotebookEdit", BuiltinClass::LocalFile),
    ("Glob", BuiltinClass::LocalSweep),
    ("Grep", BuiltinClass::LocalSweep),
    ("Bash", BuiltinClass::Shell),
    ("PowerShell", BuiltinClass::Shell),
    ("WebFetch", BuiltinClass::NetworkRead),
    ("WebSearch", BuiltinClass::NetworkRead),
    ("Agent", BuiltinClass::Delegation),
    ("Workflow", BuiltinClass::Delegation),
    ("TodoWrite", BuiltinClass::Planning),
    ("TaskCreate", BuiltinClass::Planning),
    ("TaskUpdate", BuiltinClass::Planning),
    // These two are safe only while the task list belongs to this session. The variable that shares
    // one is therefore in `REMOVED_ENV`.
    ("TaskGet", BuiltinClass::Planning),
    ("TaskList", BuiltinClass::Planning),
    ("TaskStop", BuiltinClass::Planning),
    ("AskUserQuestion", BuiltinClass::Planning),
    ("EnterPlanMode", BuiltinClass::Planning),
    ("ExitPlanMode", BuiltinClass::Planning),
    ("ToolSearch", BuiltinClass::Planning),
    ("ScheduleWakeup", BuiltinClass::Planning),
    ("ReportFindings", BuiltinClass::Planning),
    ("Skill", BuiltinClass::Skill),
    ("ListMcpResourcesTool", BuiltinClass::McpResource), // UNVERIFIED
    ("ReadMcpResourceTool", BuiltinClass::McpResource),  // UNVERIFIED
    ("ReadMcpResourceDir", BuiltinClass::McpResource),   // UNVERIFIED
    ("RefreshMcpTools", BuiltinClass::McpResource),      // UNVERIFIED
    ("Monitor", RUNS_CODE),
    ("EnterWorktree", RUNS_CODE),
    ("ExitWorktree", RUNS_CODE),
    ("LSP", RUNS_CODE),
    ("RemoteTrigger", OUTWARD),
    ("CronCreate", OUTWARD),
    ("CronDelete", OUTWARD),
    ("CronList", OUTWARD),
    ("PushNotification", OUTWARD),
    ("Artifact", OUTWARD),
    ("Projects", OUTWARD),          // UNVERIFIED
    ("ReadNotifications", OUTWARD), // UNVERIFIED
    ("SendMessage", OUTWARD),
    ("ListAgents", OUTWARD),
    ("ProposeSkills", OUTWARD), // UNVERIFIED
    ("SavePlugin", OUTWARD),
    ("SendToProject", OUTWARD),
    ("ProposeGoal", ONBOARDING),              // UNVERIFIED
    ("ShowOnboardingRolePicker", ONBOARDING), // UNVERIFIED
    ("OfferChromeSetup", ONBOARDING),         // UNVERIFIED
];
/// `read_file` is a plain local function or the namespaced notes tool. The spelling of the latter
/// is not confirmed against a running build; any other spelling is unknown and therefore denied.
const CODEX_READS: [&str; 4] = ["apply_patch", "spawn_agent", "read_file", "notes.read_file"];
const CODEX_SHELLS: [&str; 3] = ["Bash", "exec_command", "shell"];

/// The class of a vendor's own tool, or `None` for a name nobody classified.
pub fn builtin_class(vendor: HookVendor, name: &str) -> Option<BuiltinClass> {
    match vendor {
        HookVendor::Claude => CLAUDE_BUILTINS
            .iter()
            .find(|(known, _)| *known == name)
            .map(|(_, class)| *class),
        HookVendor::Codex if CODEX_SHELLS.contains(&name) => Some(BuiltinClass::Shell),
        HookVendor::Codex if name == "spawn_agent" => Some(BuiltinClass::Delegation),
        HookVendor::Codex => CODEX_READS
            .contains(&name)
            .then_some(BuiltinClass::LocalFile),
    }
}

/// Whether `name` is one of the built-in shells of a vendor.
pub fn is_shell(vendor: HookVendor, name: &str) -> bool {
    builtin_class(vendor, name) == Some(BuiltinClass::Shell)
}

/// The surface of a built-in tool that is always marked, also of one that is always refused.
pub fn native_read_surface(vendor: HookVendor, name: &str) -> Option<AuditSurface> {
    builtin_class(vendor, name)
        .filter(|class| class.is_marked())
        .map(BuiltinClass::surface)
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

/// An MCP call without an explicit policy entry. No server default applies to it. It is marked
/// all the same, in case the vendor runs it despite the denial.
fn unadmitted_mcp(reason: &'static str) -> ToolClass {
    ToolClass {
        surface: AuditSurface::Mcp,
        untrusted: true,
        basis: PRETOOL_BASIS,
        policy_rule: "mcp_servers".to_string(),
        mcp: None,
        sink: None,
        denied: Some(reason),
    }
}

/// A name that is neither a classified built-in tool nor an MCP tool, for example the tool of a newer
/// client. It is marked for the same reason as an MCP call that is not admitted.
fn unrecognized(vendor: HookVendor) -> ToolClass {
    ToolClass {
        surface: AuditSurface::Supervisor,
        untrusted: true,
        basis: PRETOOL_BASIS,
        policy_rule: format!("hooks.{}.unrecognized", vendor.as_str()),
        mcp: None,
        sink: None,
        denied: Some("tool is not recognized"),
    }
}

const CONTRADICTION: &str = "reported MCP server contradicts the tool name";

/// Whether `name` has the form `mcp__<server>__<tool>`, with neither part empty. Both may hold the
/// separator, so only a policy can say where the server ends. Any other name is no MCP tool, also
/// if it starts like one.
pub fn is_mcp_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("mcp__") else {
        return false;
    };
    // A server takes at least one character, whatever that is.
    let mut rest = rest.chars();
    rest.next().is_some()
        && rest
            .as_str()
            .split_once("__")
            .is_some_and(|(_, tool)| !tool.is_empty())
}

/// Whether a tool of `server` can be called `tool_name`. Only an MCP tool has a server.
pub fn names_server(tool_name: &str, server: &str) -> bool {
    tool_name
        .strip_prefix("mcp__")
        .and_then(|rest| rest.strip_prefix(server)?.strip_prefix("__"))
        .is_some_and(|tool| !tool.is_empty())
}

/// Whether the event names one server in its tool name and another next to it. Where the policy
/// decides which server the tool name means, that one counts.
fn contradicts(engine: &TaintEngine, call: &HookToolCall) -> bool {
    let Some(reported) = &call.mcp_server else {
        return false;
    };
    let meant = classify(engine, call.vendor, &call.tool_name).mcp;
    !names_server(&call.tool_name, reported) || meant.is_some_and(|(server, _)| server != *reported)
}

/// The answer does not depend on whether hooks are required.
fn classify(engine: &TaintEngine, vendor: HookVendor, name: &str) -> ToolClass {
    match builtin_class(vendor, name) {
        Some(class) => classify_builtin(engine, vendor, class),
        None => classify_mcp(engine, name).unwrap_or_else(|| unrecognized(vendor)),
    }
}

fn classify_builtin(engine: &TaintEngine, vendor: HookVendor, class: BuiltinClass) -> ToolClass {
    let rule = match class {
        BuiltinClass::Planning => "planning",
        _ if class.refusal().is_some() => "denied_builtin",
        _ => "read_capable",
    };
    ToolClass {
        surface: class.surface(),
        untrusted: class.is_marked(),
        basis: PRETOOL_BASIS,
        policy_rule: format!("hooks.{}.{rule}", vendor.as_str()),
        mcp: None,
        // One command can read and send, and no hook sees how. Only `deny` decides it here:
        // under `prompt` the shims ask about the programs they cover.
        sink: (class == BuiltinClass::Shell && engine.denies_shell())
            .then_some(SinkKind::ShellNetworkWrite),
        denied: class.refusal(),
    }
}

/// `None` for a name that is not one of an MCP tool.
fn classify_mcp(engine: &TaintEngine, name: &str) -> Option<ToolClass> {
    if !is_mcp_name(name) {
        return None;
    }
    let rest = name.strip_prefix("mcp__")?;
    let mut configured = engine.mcp_servers().iter().filter_map(|server| {
        let tool = rest.strip_prefix(&server.name)?.strip_prefix("__")?;
        (!tool.is_empty()).then_some((server, tool))
    });
    let (server, tool) = match (configured.next(), configured.next()) {
        (Some(only), None) => only,
        // Names that fit two configured servers identify neither.
        (Some(_), Some(_)) => return Some(unadmitted_mcp("MCP server name is ambiguous")),
        (None, _) => return Some(unadmitted_mcp("MCP server is not in the policy")),
    };
    // A server's defaults describe tools nobody looked at, so they admit nothing here. That
    // includes the exemption of a pure sink from the mark.
    if !server.tools.contains_key(tool) {
        return Some(unadmitted_mcp("MCP tool is not listed for its server"));
    }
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

/// The operation an MCP sink call stands for, as every record and every receiver names it.
fn mcp_action(
    server: &str,
    tool: &str,
    kind: SinkKind,
    payload_sha256: Option<String>,
) -> SinkAction {
    SinkAction {
        surface: AuditSurface::Mcp,
        kind,
        target: server.to_string(),
        method: tool.to_string(),
        path: format!("mcp://{server}/{tool}"),
        summary: format!("MCP {server} tool '{tool}'"),
        payload_sha256,
    }
}

/// Any shell call of a vendor, also one from the text of a skill. Its command is not known here,
/// so nothing in this describes one, and there is no payload to give a digest of.
fn shell_action(vendor: HookVendor, tool: &str, skill: bool) -> SinkAction {
    let vendor = vendor.as_str();
    let (origin, what) = if skill {
        ("skill/", "skill command for")
    } else {
        ("", "call of")
    };
    SinkAction {
        surface: AuditSurface::Shell,
        kind: SinkKind::ShellNetworkWrite,
        target: vendor.to_string(),
        method: tool.to_string(),
        path: format!("hook://{vendor}/{origin}{tool}"),
        summary: format!("{vendor} {what} shell tool '{tool}'"),
        payload_sha256: None,
    }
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
    /// Admitted, and the vendor has no event for its end. So none is missing, and one that comes
    /// anyway belongs to nothing.
    Endless,
    Ended(HookOutcome),
    Denied,
}

#[derive(Debug, Clone)]
struct Call {
    vendor: HookVendor,
    tool_name: String,
    payload_sha256: Option<String>,
    remote_target: bool,
    /// Only announced before a call, so a completion cannot be compared with it.
    review_only: bool,
    /// Announced as a command in the text of a skill, not as a tool call.
    skill: bool,
    /// Announced with the request to run outside the vendor's sandbox.
    unsandboxed: bool,
    event_ref: String,
    untrusted: bool,
    /// What the call sends out, including any bound payload digest. Only a sink has one.
    action: Option<SinkAction>,
    /// Taint state revision it was announced at.
    revision: u64,
    /// A receiver has already delivered something on the strength of this call.
    consumed: bool,
    state: CallState,
}

impl Call {
    /// Whether every field that both kinds of event carry is the same.
    fn shares_identity(&self, call: &HookToolCall) -> bool {
        self.vendor == call.vendor
            && self.tool_name == call.tool_name
            && self.payload_sha256 == call.payload_sha256
            && self.remote_target == call.remote_target
    }
}

/// Which vendor sessions announced themselves and which calls are known.
#[derive(Debug, Default)]
pub struct HookLedger {
    required: Option<HookVendor>,
    sealed: bool,
    sessions: BTreeSet<(HookVendor, String)>,
    calls: BTreeMap<CallKey, Call>,
    status: HookStatus,
}

/// What the supervisor needs to judge a finished or running session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HookStatus {
    pub session_started: bool,
    /// Admitted calls without a completion. Their results may still have been used.
    pub outstanding: usize,
    /// Calls the vendor reported as finished. Not a statement about their results.
    pub completed: usize,
    /// Calls the vendor reported as failed or interrupted. They are accounted for too.
    pub failed: usize,
    pub interrupted: usize,
    /// Admitted skill commands. Whether they ended, and how, is not reported by any vendor.
    pub skill_commands: usize,
}

impl HookLedger {
    pub(crate) fn require(&mut self, vendor: HookVendor) {
        self.required = Some(vendor);
    }

    pub(crate) fn status(&self) -> HookStatus {
        self.status
    }

    pub(crate) fn seal(&mut self) -> HookStatus {
        self.sealed = true;
        self.status
    }

    fn insert(&mut self, key: CallKey, call: Call) {
        match call.state {
            CallState::Outstanding => self.status.outstanding += 1,
            CallState::Endless => self.status.skill_commands += 1,
            CallState::Ended(_) | CallState::Denied => {}
        }
        self.calls.insert(key, call);
    }

    /// The call that `ask` may use up, or why there is none. An open call can cover one delivery,
    /// and only if no other open call could be meant.
    fn redeemable(
        &mut self,
        ask: &HookSinkRequest,
    ) -> std::result::Result<&mut Call, &'static str> {
        let unspent = |call: &Call| call.state == CallState::Outstanding && !call.consumed;
        let operation = SinkAction {
            payload_sha256: None,
            ..ask.action.clone()
        };
        let same_op = |call: &Call| {
            call.action.as_ref().is_some_and(|action| {
                SinkAction {
                    payload_sha256: None,
                    ..action.clone()
                } == operation
            })
        };
        let candidates = self
            .calls
            .values()
            .filter(|call| unspent(call) && same_op(call))
            .count();
        let call = self
            .calls
            .values_mut()
            .find(|call| call.event_ref == ask.event_ref)
            .ok_or("no such call in this session")?;
        if call.consumed {
            Err("the call was already used for a delivery")
        } else if !unspent(call) {
            Err("the call is not open")
        } else if !same_op(call) {
            Err("the call is for another operation")
        } else if candidates != 1 {
            Err("more than one open call fits this delivery")
        } else if call.action.as_ref() != Some(&ask.action) {
            Err("the call is for another payload")
        } else if call.revision != ask.expected_revision {
            Err("the call was admitted at another taint revision")
        } else {
            Ok(call)
        }
    }

    fn end(&mut self, key: &CallKey, outcome: HookOutcome) {
        let Some(call) = self.calls.get_mut(key) else {
            return;
        };
        if call.state == CallState::Outstanding {
            call.state = CallState::Ended(outcome);
            self.status.outstanding -= 1;
            *match outcome {
                HookOutcome::Completed => &mut self.status.completed,
                HookOutcome::Failed => &mut self.status.failed,
                HookOutcome::Interrupted => &mut self.status.interrupted,
            } += 1;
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

fn closed(closure: GateClosure) -> HookRefusal {
    match closure {
        GateClosure::AuditFailed => refuse(503, "audit unavailable"),
        GateClosure::SessionStartMissing => refuse(409, "session start came after its deadline"),
        _ => refuse(409, INVALID),
    }
}

/// Vendor ids are opaque labels. Anything but short printable ASCII is refused.
pub fn is_wire_id(id: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_graphic())
}

/// A request id is 16 random bytes in lowercase hex.
pub fn is_request_id(id: &str) -> bool {
    id.len() == 2 * REQUEST_ID_BYTES
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// An event reference of a hook, as [`new_ref`] makes it.
pub fn is_event_ref(reference: &str) -> bool {
    reference.strip_prefix("hook_").is_some_and(|hex| {
        hex.len() == 16
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// A server name as a vendor reports it, which may hold more than a tool name can.
pub fn is_server_name(name: &str) -> bool {
    (1..=MAX_TOOL_NAME_BYTES).contains(&name.len())
        && !name.trim().is_empty()
        && !name.chars().any(char::is_control)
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
    fn admit(&self, session_id: &str, request_id: &str) -> HookResult<()> {
        if session_id != self.session_id {
            return Err(refuse(403, "hook belongs to another supervisor session"));
        }
        if !is_request_id(request_id) {
            return Err(refuse(400, "malformed hook request id"));
        }
        self.engine.admission().map(|_| ()).map_err(closed)
    }

    /// Wait for the turn of this event. Whatever invalidated the session in the meantime counts.
    fn ledger(&self) -> HookResult<MutexGuard<'a, HookLedger>> {
        #[cfg(test)]
        tests::reached(tests::Point::Ledger);
        let ledger = self.engine.hook_ledger();
        if ledger.sealed {
            return Err(refuse(409, "session has ended"));
        }
        self.engine.admission().map_err(closed)?;
        Ok(ledger)
    }

    /// The last step of every event. Gates and taint are read together, so a session that was
    /// invalidated while the event was handled gets no acknowledgement.
    fn ack(
        &self,
        op: HookOp,
        request_id: &str,
        event_ref: String,
        read_marked: bool,
        decision: HookDecision,
    ) -> HookResult<HookAck> {
        #[cfg(test)]
        tests::reached(tests::Point::Ack);
        let (taint_state_seq, untrusted_read) = self.engine.admission().map_err(closed)?;
        let announced = matches!(op, HookOp::ObserveHookRead | HookOp::ObserveHookSkillShell);
        if announced && read_marked && !untrusted_read {
            return Err(refuse(409, CLEARED));
        }
        Ok(HookAck {
            request_id: request_id.to_string(),
            op,
            event: op.event(),
            session_id: self.session_id.to_string(),
            event_ref,
            taint_state_seq,
            untrusted_read,
            read_marked,
            decision,
            unsandboxed: false,
        })
    }

    /// A vendor session that continues an earlier one brings that context along, and this supervisor
    /// saw nothing of it. Unless the same vendor session was announced here before, it is marked.
    /// That goes for every start but `startup`, also for `clear`, whose context should be empty.
    pub fn session_start(&self, start: &HookSessionStart) -> HookResult<HookAck> {
        self.admit(&start.session_id, &start.request_id)?;
        if !is_wire_id(&start.vendor_session) {
            return Err(refuse(400, "malformed hook identifier"));
        }
        let mut ledger = self.ledger()?;
        if ledger.required.is_some_and(|v| v != start.vendor) {
            return Err(refuse(403, "unexpected hook vendor"));
        }
        let session = (start.vendor, start.vendor_session.clone());
        if ledger.sessions.len() >= MAX_VENDOR_SESSIONS && !ledger.sessions.contains(&session) {
            return Err(refuse(429, "too many vendor sessions"));
        }
        let surface = AuditSurface::Supervisor;
        let identity = format!("{}/resumed_context", start.vendor.as_str());
        let continued =
            start.source != HookStartSource::Startup && !ledger.sessions.contains(&session);
        // As for a call, the mark comes first, then the records, then the answer.
        let marked = continued.then(|| self.engine.mark_untrusted_read(surface, identity.as_str()));
        let event_ref = self.event_ref()?;
        let mut log = self.recorder()?;
        log.append(
            surface,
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
        if let Some(seq) = marked {
            log.append(
                surface,
                SOURCE_READ_EVENT,
                AuditDecision::Info,
                json!({
                    "schema": PROVENANCE_SCHEMA,
                    "channel": HOOK_CHANNEL,
                    "stage": "context_resumed",
                    "event_ref": event_ref,
                    "source_identity": identity,
                    "classification": TaintSourceClass::Untrusted,
                    "basis": RESUMED_BASIS,
                    "policy_rule": "hooks.resumed_context",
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
        }
        drop(log);
        // Writing the record took time. The receipt counts only if it is still in time now.
        self.engine.open_after_session_start().map_err(closed)?;
        ledger.sessions.insert(session);
        ledger.status.session_started = true;
        self.ack(
            HookOp::ObserveHookSessionStart,
            &start.request_id,
            event_ref,
            false,
            HookDecision::Allow,
        )
    }

    fn check_call(&self, call: &HookToolCall, ended: bool) -> HookResult<()> {
        self.admit(&call.session_id, &call.request_id)?;
        let ids = [&call.vendor_session, &call.tool_use_id];
        let optional = [&call.turn, &call.agent];
        if !ids.into_iter().all(|id| is_wire_id(id))
            || !optional.into_iter().flatten().all(|id| is_wire_id(id))
            || !is_tool_name(&call.tool_name)
            || call
                .mcp_server
                .as_deref()
                .is_some_and(|name| !is_server_name(name))
            || call
                .payload_sha256
                .as_deref()
                .is_some_and(|digest| validate_raw_sha256_hex(digest).is_err())
        {
            return Err(refuse(400, "malformed hook identifier"));
        }
        if call.outcome.is_some() != ended {
            return Err(refuse(400, "malformed hook outcome"));
        }
        Ok(())
    }

    fn conflict(&self, known: &Call, call: &HookToolCall) -> HookRefusal {
        let recorded = self.recorder().and_then(|mut log| {
            log.append(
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
            )
        });
        recorded
            .err()
            .unwrap_or(refuse(409, "tool call id was reused"))
    }

    /// Runs before the tool. The mark comes first, then the records, then the answer.
    pub fn pre_tool(&self, call: &HookToolCall) -> HookResult<HookAck> {
        self.announce(call, HookOp::ObserveHookRead)
    }

    /// Runs before a shell command in the text of a skill. The vendor reports such a command
    /// neither as a tool call nor at its end.
    pub fn pre_skill_shell(&self, call: &HookToolCall) -> HookResult<HookAck> {
        if call.vendor != HookVendor::Claude || !is_shell(call.vendor, &call.tool_name) {
            return Err(refuse(400, "malformed skill command"));
        }
        self.announce(call, HookOp::ObserveHookSkillShell)
    }

    fn announce(&self, call: &HookToolCall, op: HookOp) -> HookResult<HookAck> {
        self.check_call(call, false)?;
        let skill = op == HookOp::ObserveHookSkillShell;
        let compose = self.engine.compose_shell();
        let mut ledger = self.ledger()?;
        if ledger.required.is_some_and(|v| v != call.vendor) {
            return Err(refuse(403, "unexpected hook vendor"));
        }
        let session = (call.vendor, call.vendor_session.clone());
        if ledger.required.is_some() && !ledger.sessions.contains(&session) {
            return Err(refuse(
                409,
                "no session start receipt for this vendor session",
            ));
        }

        let key = key_of(call);
        if contradicts(self.engine, call) {
            return Err(self.contradicted(&mut ledger, key, call));
        }
        let known = ledger.calls.get(&key).cloned();
        if let Some(known) = &known {
            let same = known.shares_identity(call)
                && known.review_only == call.review_only
                && known.skill == skill
                && (known.unsandboxed == call.unsandboxed || !compose);
            if !same || matches!(known.state, CallState::Ended(_)) {
                return Err(self.conflict(known, call));
            }
            // An admitted sink is decided again, because taint may have been raised since.
            if known.action.is_none() || known.state == CallState::Denied {
                let decision = match known.state {
                    CallState::Denied => HookDecision::Deny,
                    _ => HookDecision::Allow,
                };
                let event_ref = known.event_ref.clone();
                let ack = self.ack(op, &call.request_id, event_ref, known.untrusted, decision);
                return self.in_compose(ack, call, skill);
            }
        } else if ledger.status.outstanding >= MAX_OUTSTANDING_CALLS {
            return Err(refuse(429, "too many outstanding tool calls"));
        } else if ledger.calls.len() >= MAX_SESSION_CALLS {
            return Err(refuse(429, "too many tool calls in this session"));
        }

        let class = classify(self.engine, call.vendor, &call.tool_name);
        let origin = if skill { "/skill" } else { "" };
        let identity = format!("{}{origin}/{}", call.vendor.as_str(), call.tool_name);
        let marked = class.untrusted.then(|| {
            self.engine
                .mark_untrusted_read(class.surface, identity.as_str())
        });
        let mut seq = marked.unwrap_or_else(|| self.engine.revision());
        let event_ref = match &known {
            Some(known) => known.event_ref.clone(),
            None => self.event_ref()?,
        };
        let mut log = self.recorder()?;

        let mut denied = if call.remote_target {
            Some("remote targets are not admitted")
        } else if call.review_only {
            Some("recorded reviews are not admitted")
        } else if compose && skill {
            Some("skill shell commands are not admitted in compose mode")
        } else if compose && call.unsandboxed {
            Some("the call asks to run outside the sandbox")
        } else {
            class.denied
        };
        let action = class.sink.map(|kind| match &class.mcp {
            Some((server, tool)) => mcp_action(server, tool, kind, call.payload_sha256.clone()),
            None => shell_action(call.vendor, &call.tool_name, skill),
        });
        if class.untrusted || class.mcp.is_some() {
            record_intent(&mut log, call, &class, &identity, &event_ref, seq, marked)?;
        } else if denied.is_none() {
            // A planning tool is no source, so its call is recorded as admitted and not as a read.
            log.append(
                class.surface,
                ADMITTED_EVENT,
                AuditDecision::Info,
                json!({
                    "schema": PROVENANCE_SCHEMA,
                    "channel": HOOK_CHANNEL,
                    "stage": "tool_admitted",
                    "event_ref": event_ref,
                    "tool_or_method": call.tool_name,
                    "policy_rule": class.policy_rule,
                }),
            )?;
        }
        if let (Some(action), None) = (&action, denied) {
            (denied, seq) = self.decide_sink(&mut log, action, &event_ref)?;
        }
        // A gated sink already has its own decision record.
        let gated = denied == Some(GATED);
        if let Some(reason) = denied.filter(|_| !gated) {
            log.append(
                class.surface,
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

        let decision = match denied {
            Some(_) => HookDecision::Deny,
            None => HookDecision::Allow,
        };
        let ack = self.ack(
            op,
            &call.request_id,
            event_ref.clone(),
            marked.is_some(),
            decision,
        );
        // A repeated event does not change its call: the first copy may already have run.
        if known.is_none() {
            let admitted = ack.is_ok() && decision == HookDecision::Allow;
            ledger.insert(
                key,
                Call {
                    vendor: call.vendor,
                    tool_name: call.tool_name.clone(),
                    payload_sha256: call.payload_sha256.clone(),
                    remote_target: call.remote_target,
                    review_only: call.review_only,
                    skill,
                    unsandboxed: call.unsandboxed,
                    event_ref,
                    untrusted: marked.is_some(),
                    action,
                    revision: seq,
                    consumed: false,
                    state: match (admitted, skill) {
                        (true, false) => CallState::Outstanding,
                        (true, true) => CallState::Endless,
                        (false, _) => CallState::Denied,
                    },
                },
            );
        }
        self.in_compose(ack, call, skill)
    }

    /// The answer as compose mode gives it. A skill's command is refused like an event that was not
    /// accepted, because the adapter's text for a denied one names a policy rule that may not hold.
    fn in_compose(
        &self,
        ack: HookResult<HookAck>,
        call: &HookToolCall,
        skill: bool,
    ) -> HookResult<HookAck> {
        let ack = ack?;
        if !self.engine.compose_shell() {
            return Ok(ack);
        }
        if skill {
            return Err(refuse(403, "skill shell commands are not admitted"));
        }
        let unsandboxed = call.unsandboxed && ack.decision == HookDecision::Deny;
        Ok(HookAck { unsandboxed, ..ack })
    }

    /// Refuse a call that names two servers. It may be the read of either, so it is marked, and a
    /// later completion of it fits no admitted call.
    fn contradicted(
        &self,
        ledger: &mut HookLedger,
        key: CallKey,
        call: &HookToolCall,
    ) -> HookRefusal {
        let class = unadmitted_mcp(CONTRADICTION);
        let identity = format!("{}/{}", call.vendor.as_str(), call.tool_name);
        let seq = self
            .engine
            .mark_untrusted_read(class.surface, identity.as_str());
        let recorded = self.event_ref().and_then(|event_ref| {
            let mut log = self.recorder()?;
            record_intent(
                &mut log,
                call,
                &class,
                &identity,
                &event_ref,
                seq,
                Some(seq),
            )?;
            log.append(
                class.surface,
                DENIED_EVENT,
                AuditDecision::Deny,
                json!({
                    "channel": HOOK_CHANNEL,
                    "event_ref": event_ref,
                    "target": call.vendor,
                    "method": call.tool_name,
                    "reason": CONTRADICTION,
                }),
            )?;
            Ok(event_ref)
        });
        let event_ref = match recorded {
            Ok(event_ref) => event_ref,
            Err(refusal) => return refusal,
        };
        // An earlier call with this id keeps its state: it may already have run.
        if !ledger.calls.contains_key(&key) && ledger.calls.len() < MAX_SESSION_CALLS {
            ledger.insert(
                key,
                Call {
                    vendor: call.vendor,
                    tool_name: call.tool_name.clone(),
                    payload_sha256: call.payload_sha256.clone(),
                    remote_target: call.remote_target,
                    review_only: call.review_only,
                    skill: false,
                    unsandboxed: call.unsandboxed,
                    event_ref,
                    untrusted: true,
                    action: None,
                    revision: seq,
                    consumed: false,
                    state: CallState::Denied,
                },
            );
        }
        refuse(409, CONTRADICTION)
    }

    /// Decide a sink from the current state, and return the revision of that state. Nobody can be
    /// asked within a hook's deadline, so `prompt` refuses here too. A shell is never allowed: its
    /// own mark refuses it, and if that mark is gone by now, this does.
    fn decide_sink(
        &self,
        log: &mut Recorder<'_>,
        action: &SinkAction,
        event_ref: &str,
    ) -> HookResult<(Option<&'static str>, u64)> {
        #[cfg(test)]
        tests::reached(tests::Point::Decision);
        let (record, evaluation) = self.engine.evaluate_sink_recorded(action);
        let (event, decision, sha, reason, denied) = match evaluation {
            SinkEvaluation::Allow { .. } if action.kind == SinkKind::ShellNetworkWrite => {
                return Ok((Some(UNMARKED_SHELL), record.taint_state_seq));
            }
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
            action.surface,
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
        Ok((denied, record.taint_state_seq))
    }

    /// Decide one delivery that reached a receiver, and use up its call if it may go out.
    pub fn consume_admission(&self, ask: &HookSinkRequest) -> HookSinkReply {
        match self.redeem(ask) {
            Ok(revision) => HookSinkReply::new(ask, revision, None),
            Err(refusal) => HookSinkReply::new(ask, self.engine.revision(), Some(refusal)),
        }
    }

    /// The ledger stays locked from the first check to the last. A completion, another hook event
    /// or a second delivery is therefore handled either before all of this or after it.
    fn redeem(&self, ask: &HookSinkRequest) -> HookResult<u64> {
        self.admit(&ask.session_id, &ask.request_id)?;
        let digests = [Some(&ask.body_digest), ask.action.payload_sha256.as_ref()];
        let digested = |digest: Option<&String>| {
            digest.is_some_and(|value| validate_raw_sha256_hex(value).is_ok())
        };
        if !is_event_ref(&ask.event_ref) || !digests.into_iter().all(digested) {
            return Err(refuse(400, "malformed delivery"));
        }
        let mut ledger = self.ledger()?;
        let call = match ledger.redeemable(ask) {
            Ok(call) => call,
            Err(why) => return Err(self.refuse_delivery(ask, why)),
        };
        // Whoever raises a mark records it before its source is read. With the log locked, that
        // happens either before this decision, which then sees the mark, or after its record.
        let mut log = self.recorder()?;
        let (record, evaluation) = self.engine.evaluate_sink_recorded(&ask.action);
        let (event, decision, sha, reason) = match evaluation {
            _ if record.taint_state_seq != ask.expected_revision => {
                drop(log);
                return Err(self.refuse_delivery(ask, CHANGED));
            }
            SinkEvaluation::Allow { action_sha256 } => {
                // Used up before anything is written, so no failure below makes it usable again.
                call.consumed = true;
                (
                    "taint_sink_allowed",
                    AuditDecision::Allow,
                    action_sha256,
                    None,
                )
            }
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
            ),
        };
        log.append(
            AuditSurface::Mcp,
            event,
            decision,
            record.annotate(json!({
                "channel": RECEIVER_CHANNEL,
                "request_id": ask.request_id,
                "event_ref": ask.event_ref,
                "expected_revision": ask.expected_revision,
                "body_digest": ask.body_digest,
                "target": ask.action.target,
                "method": ask.action.method,
                "path": ask.action.path,
                "action_sha256": sha,
                "reason": reason,
            })),
        )?;
        drop(log);
        if decision != AuditDecision::Allow {
            return Err(refuse(403, GATED));
        }
        #[cfg(test)]
        tests::reached(tests::Point::Ack);
        // Writing the record took time. A mark from another channel may have come in meanwhile.
        match self.engine.admission().map_err(closed)? {
            (revision, false) if revision == ask.expected_revision => Ok(revision),
            _ => Err(self.refuse_delivery(ask, CHANGED)),
        }
    }

    fn refuse_delivery(&self, ask: &HookSinkRequest, reason: &'static str) -> HookRefusal {
        let recorded = self.recorder().and_then(|mut log| {
            log.append(
                AuditSurface::Mcp,
                SINK_REFUSED_EVENT,
                AuditDecision::Deny,
                json!({
                    "channel": RECEIVER_CHANNEL,
                    "request_id": ask.request_id,
                    "event_ref": ask.event_ref,
                    "expected_revision": ask.expected_revision,
                    "body_digest": ask.body_digest,
                    "reason": reason,
                }),
            )
        });
        recorded.err().unwrap_or(refuse(409, reason))
    }

    /// Runs after the tool. It links a completion to its call and never lowers taint. A completion
    /// that fits no admitted call means that a call ran without protection, which cannot be
    /// repaired. That includes one whose tool, server or target differs from what was admitted.
    pub fn post_tool(&self, call: &HookToolCall) -> HookResult<HookAck> {
        self.check_call(call, true)?;
        let outcome = call.outcome.ok_or(refuse(400, "malformed hook outcome"))?;
        let mut ledger = self.ledger()?;
        let key = key_of(call);
        if call.unsandboxed && self.engine.compose_shell() {
            return Err(self.ran_unsandboxed(&ledger, &key, call));
        }
        let known = ledger
            .calls
            .get(&key)
            .filter(|known| known.shares_identity(call))
            .filter(|known| !matches!(known.state, CallState::Denied | CallState::Endless))
            .filter(|_| !contradicts(self.engine, call));
        let Some(known) = known.cloned() else {
            return Err(self.orphan(call));
        };
        match known.state {
            CallState::Ended(earlier) if earlier != outcome => {
                return Err(self.conflict(&known, call));
            }
            CallState::Outstanding => {
                let (event_type, stage) = match outcome {
                    HookOutcome::Completed => (COMPLETED_EVENT, "tool_completed"),
                    HookOutcome::Failed => (FAILED_EVENT, "tool_failed"),
                    HookOutcome::Interrupted => (FAILED_EVENT, "tool_interrupted"),
                };
                self.recorder()?.append(
                    AuditSurface::Supervisor,
                    event_type,
                    AuditDecision::Info,
                    json!({
                        "schema": PROVENANCE_SCHEMA,
                        "channel": HOOK_CHANNEL,
                        "stage": stage,
                        "event_ref": known.event_ref,
                        "tool_or_method": call.tool_name,
                        // No hook shows what a tool returned to the client or the model.
                        "delivered_bytes": "not_observed",
                    }),
                )?;
                ledger.end(&key, outcome);
            }
            _ => {}
        }
        self.ack(
            HookOp::ObserveHookPostTool,
            &call.request_id,
            known.event_ref,
            known.untrusted,
            HookDecision::Allow,
        )
    }

    /// A shell command had the whole box, and not only what the vendor's sandbox leaves of it. That
    /// cannot be undone, so the session ends.
    fn ran_unsandboxed(
        &self,
        ledger: &HookLedger,
        key: &CallKey,
        call: &HookToolCall,
    ) -> HookRefusal {
        self.engine.close_gates(GateClosure::UnsandboxedShell);
        let known = ledger.calls.get(key).map(|known| known.event_ref.clone());
        let recorded = known
            .map_or_else(|| self.event_ref(), Ok)
            .and_then(|event_ref| {
                self.recorder()?.append(
                AuditSurface::Shell,
                UNSANDBOXED_EVENT,
                AuditDecision::Deny,
                json!({
                    "channel": HOOK_CHANNEL,
                    "event_ref": event_ref,
                    "target": call.vendor,
                    "method": call.tool_name,
                    "reason": "a shell call ran outside the sandbox; the session is invalidated",
                }),
            )
            });
        recorded
            .err()
            .unwrap_or(refuse(409, "a shell call ran outside the sandbox"))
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
const CHANGED: &str = "the taint revision changed";
const CLEARED: &str = "taint was cleared after this call was admitted";
const INVALID: &str = "session is invalidated";
const UNMARKED_SHELL: &str = "taint was cleared before this shell call was decided";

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
    use crate::config::{AuthMode, Config, TaintSinkAction};
    use std::cell::RefCell;
    use std::sync::Barrier;
    use std::thread;
    use std::time::{Duration, Instant};

    /// Steps before which a test can hold one thread to put another event exactly there.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(super) enum Point {
        Ledger,
        Decision,
        Ack,
    }

    type Pause = (Point, Box<dyn FnOnce()>);

    thread_local! {
        static PAUSE: RefCell<Option<Pause>> = const { RefCell::new(None) };
    }

    pub(super) fn reached(point: Point) {
        let due = PAUSE.with_borrow_mut(|slot| slot.take_if(|(at, _)| *at == point));
        if let Some((_, then)) = due {
            then();
        }
    }

    fn pause_at(point: Point, then: impl FnOnce() + 'static) {
        PAUSE.set(Some((point, Box::new(then))));
    }

    fn engine() -> TaintEngine {
        TaintEngine::new(&Config::from_yaml_str(&Config::starter_yaml(AuthMode::ApiKey)).unwrap())
            .unwrap()
    }

    struct Fixture {
        dir: tempfile::TempDir,
        engine: TaintEngine,
        audit: Mutex<AuditLogger>,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let audit = Mutex::new(AuditLogger::open(dir.path().join("audit")).unwrap());
            Self {
                dir,
                engine: engine(),
                audit,
            }
        }

        fn hooks(&self) -> HookObserver<'_> {
            HookObserver {
                engine: &self.engine,
                audit: Some(&self.audit),
                session_id: "sess",
            }
        }

        fn log(&self) -> String {
            std::fs::read_to_string(self.dir.path().join("audit")).unwrap()
        }
    }

    fn call(id: &str) -> HookToolCall {
        HookToolCall {
            request_id: "0123456789abcdef0123456789abcdef".into(),
            vendor: HookVendor::Claude,
            session_id: "sess".into(),
            vendor_session: "vendor".into(),
            turn: None,
            agent: None,
            tool_use_id: id.into(),
            tool_name: "Read".into(),
            mcp_server: None,
            payload_sha256: None,
            remote_target: false,
            review_only: false,
            outcome: None,
            unsandboxed: false,
        }
    }

    fn ended(id: &str, outcome: HookOutcome) -> HookToolCall {
        HookToolCall {
            outcome: Some(outcome),
            ..call(id)
        }
    }

    fn done(id: &str) -> HookToolCall {
        ended(id, HookOutcome::Completed)
    }

    fn start() -> HookSessionStart {
        HookSessionStart {
            request_id: call("").request_id,
            vendor: HookVendor::Claude,
            session_id: "sess".into(),
            vendor_session: "vendor".into(),
            source: HookStartSource::Startup,
        }
    }

    fn fill(engine: &TaintEngine, count: usize, state: CallState) {
        let mut ledger = engine.hook_ledger();
        for n in 0..count {
            let call = call(&format!("filler-{n}"));
            ledger.insert(
                key_of(&call),
                Call {
                    vendor: call.vendor,
                    tool_name: call.tool_name.clone(),
                    payload_sha256: None,
                    remote_target: false,
                    review_only: false,
                    skill: false,
                    unsandboxed: false,
                    event_ref: "hook_fixture".into(),
                    untrusted: true,
                    action: None,
                    revision: 1,
                    consumed: false,
                    state,
                },
            );
        }
    }

    #[test]
    fn outstanding_calls_are_bounded_and_completion_frees_a_place() {
        let f = Fixture::new();
        fill(&f.engine, MAX_OUTSTANDING_CALLS, CallState::Outstanding);
        assert_eq!(
            f.hooks().pre_tool(&call("one-more")).unwrap_err().status,
            429
        );
        f.hooks().post_tool(&done("filler-0")).unwrap();
        assert!(f.hooks().pre_tool(&call("one-more")).is_ok());
    }

    #[test]
    fn a_full_session_refuses_new_calls_and_still_knows_the_first_id() {
        let f = Fixture::new();
        f.hooks().pre_tool(&call("running")).unwrap();
        let ended = CallState::Ended(HookOutcome::Completed);
        fill(&f.engine, MAX_SESSION_CALLS - 1, ended);

        let full = f.hooks().pre_tool(&call("one-more")).unwrap_err();
        assert_eq!(full.reason, "too many tool calls in this session");
        for id in ["filler-0", "filler-20000"] {
            let reused = f.hooks().pre_tool(&call(id)).unwrap_err();
            assert_eq!(reused.reason, "tool call id was reused", "{id}");
        }
        // A call that was admitted before can still finish, and frees no place.
        f.hooks().post_tool(&done("running")).unwrap();
        assert_eq!(f.engine.gate_closure(), None);
        assert_eq!(f.hooks().pre_tool(&call("one-more")).unwrap_err(), full);
    }

    #[test]
    fn a_completion_for_another_target_is_not_the_admitted_call() {
        let f = Fixture::new();
        f.hooks().pre_tool(&call("a")).unwrap();
        let elsewhere = HookToolCall {
            remote_target: true,
            ..done("a")
        };
        assert_eq!(f.hooks().post_tool(&elsewhere).unwrap_err().status, 409);
        assert_eq!(f.engine.gate_closure(), Some(GateClosure::OrphanCompletion));
        assert_eq!(f.engine.hook_status().outstanding, 1);
    }

    #[test]
    fn a_repeated_announcement_with_other_flags_conflicts() {
        let f = Fixture::new();
        f.hooks().pre_tool(&call("a")).unwrap();
        for changed in [
            HookToolCall {
                remote_target: true,
                ..call("a")
            },
            HookToolCall {
                review_only: true,
                ..call("a")
            },
        ] {
            let refused = f.hooks().pre_tool(&changed).unwrap_err();
            assert_eq!(refused.reason, "tool call id was reused");
        }
    }

    #[test]
    fn failed_and_interrupted_calls_are_told_apart_from_completed_ones() {
        let f = Fixture::new();
        for (id, outcome) in [
            ("a", HookOutcome::Completed),
            ("b", HookOutcome::Failed),
            ("c", HookOutcome::Interrupted),
        ] {
            f.hooks().pre_tool(&call(id)).unwrap();
            f.hooks().post_tool(&ended(id, outcome)).unwrap();
            f.hooks().post_tool(&ended(id, outcome)).unwrap();
        }
        f.hooks().pre_tool(&call("d")).unwrap();
        // The first report stands.
        let changed = f.hooks().post_tool(&ended("b", HookOutcome::Completed));
        assert_eq!(changed.unwrap_err().reason, "tool call id was reused");

        let status = f.engine.hook_status();
        assert_eq!(
            (status.completed, status.failed, status.interrupted),
            (1, 1, 1)
        );
        assert_eq!(status.outstanding, 1);
        let log = f.log();
        for (stage, times) in [
            ("tool_completed", 1),
            ("tool_failed", 1),
            ("tool_interrupted", 1),
        ] {
            assert_eq!(
                log.matches(&format!("\"stage\":\"{stage}\"")).count(),
                times
            );
        }
        assert_eq!(
            log.matches("\"delivered_bytes\":\"not_observed\"").count(),
            3
        );
    }

    #[test]
    fn an_outcome_belongs_to_the_end_of_a_call_only() {
        let f = Fixture::new();
        assert_eq!(f.hooks().pre_tool(&done("a")).unwrap_err().status, 400);
        f.hooks().pre_tool(&call("a")).unwrap();
        assert_eq!(f.hooks().post_tool(&call("a")).unwrap_err().status, 400);
        let mut anonymous = call("b");
        for id in ["", "0123", "0123456789ABCDEF0123456789ABCDEF"] {
            anonymous.request_id = id.into();
            assert_eq!(f.hooks().pre_tool(&anonymous).unwrap_err().status, 400);
        }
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

    /// The announcement has passed its first check and waits for its turn when a completion that
    /// nobody announced invalidates the session.
    #[test]
    fn an_event_that_waited_during_an_invalidation_is_refused() {
        for admitted_before in [false, true] {
            let f = Fixture::new();
            if admitted_before {
                f.hooks().pre_tool(&call("a")).unwrap();
            }
            let meet = std::sync::Arc::new(Barrier::new(2));
            let refused = thread::scope(|scope| {
                let waiting = std::sync::Arc::clone(&meet);
                let hooks = f.hooks();
                let pre = scope.spawn(move || {
                    pause_at(Point::Ledger, move || {
                        waiting.wait();
                        waiting.wait();
                    });
                    hooks.pre_tool(&call("a"))
                });
                meet.wait();
                assert_eq!(f.engine.gate_closure(), None);
                f.hooks().post_tool(&done("orphan")).unwrap_err();
                meet.wait();
                pre.join().unwrap().unwrap_err()
            });
            assert_eq!(refused.reason, "session is invalidated");
            let expected = usize::from(admitted_before);
            assert_eq!(f.engine.hook_status().outstanding, expected);
        }
    }

    #[test]
    fn a_session_invalidated_while_an_event_is_handled_admits_nothing() {
        let f = std::sync::Arc::new(Fixture::new());
        let other = std::sync::Arc::clone(&f);
        pause_at(Point::Ack, move || {
            other.engine.close_gates(GateClosure::HookConfigChanged);
        });
        let refused = f.hooks().pre_tool(&call("a")).unwrap_err();
        assert_eq!(refused.reason, "session is invalidated");
        assert_eq!(f.engine.hook_status().outstanding, 0);
    }

    /// A session whose policy denies the shell.
    fn strict() -> Fixture {
        let mut f = Fixture::new();
        let yaml = Config::starter_yaml(AuthMode::ApiKey);
        let mut cfg = Config::from_yaml_str(&yaml).unwrap();
        cfg.taint.on_untrusted_read.shell_network_write = TaintSinkAction::Deny;
        f.engine = TaintEngine::new(&cfg).unwrap();
        f
    }

    fn shell(id: &str, tool: &str) -> HookToolCall {
        HookToolCall {
            tool_name: tool.into(),
            ..call(id)
        }
    }

    #[test]
    fn a_denied_skill_command_is_refused_once_and_owes_no_end() {
        for tool in SHELLS {
            let f = strict();
            let refused = f.hooks().pre_skill_shell(&shell("a", tool)).unwrap();
            assert_eq!(refused.decision, HookDecision::Deny);
            assert!(refused.untrusted_read && refused.read_marked);
            let log = f.log();
            assert_eq!(log.lines().count(), 3, "{log}");
            assert_eq!(log.matches("taint_sink_denied").count(), 1, "{log}");
            assert!(
                log.contains(&format!("\"path\":\"hook://claude/skill/{tool}\"")),
                "{log}"
            );
            assert_eq!(f.engine.hook_status(), HookStatus::default());

            let again = f.hooks().pre_skill_shell(&shell("a", tool)).unwrap();
            assert_eq!(again.decision, HookDecision::Deny);
            assert_eq!(again.event_ref, refused.event_ref);
            assert_eq!(f.log(), log, "a repeated event is not recorded again");

            let ran = HookToolCall {
                outcome: Some(HookOutcome::Completed),
                ..shell("a", tool)
            };
            f.hooks().post_tool(&ran).unwrap_err();
            assert_eq!(f.engine.gate_closure(), Some(GateClosure::OrphanCompletion));
        }
    }

    /// Without `deny` the command runs and counts as a read. Nothing will report its end, so none
    /// is waited for, and one that comes anyway is not taken for it.
    #[test]
    fn an_admitted_skill_command_is_marked_and_expects_no_end() {
        let f = Fixture::new();
        let first = f.hooks().pre_skill_shell(&shell("a", "Bash")).unwrap();
        assert_eq!(first.decision, HookDecision::Allow);
        assert!(first.untrusted_read && first.read_marked);
        let again = f.hooks().pre_skill_shell(&shell("a", "Bash")).unwrap();
        assert_eq!(again.event_ref, first.event_ref);
        let status = f.engine.hook_status();
        assert_eq!((status.outstanding, status.skill_commands), (0, 1));
        assert!(f
            .log()
            .contains("\"source_identity\":\"claude/skill/Bash\""));

        // The same id cannot also be a tool call.
        let reused = f.hooks().pre_tool(&shell("a", "Bash")).unwrap_err();
        assert_eq!(reused.reason, "tool call id was reused");
        let ran = HookToolCall {
            outcome: Some(HookOutcome::Completed),
            ..shell("a", "Bash")
        };
        f.hooks().post_tool(&ran).unwrap_err();
        assert_eq!(f.engine.gate_closure(), Some(GateClosure::OrphanCompletion));
    }

    #[test]
    fn only_a_shell_of_claude_can_be_a_skill_command() {
        for f in [Fixture::new(), strict()] {
            let foreign = HookToolCall {
                vendor: HookVendor::Codex,
                ..shell("a", "Bash")
            };
            for wrong in [foreign, shell("a", "Read"), shell("a", "bash")] {
                let refused = f.hooks().pre_skill_shell(&wrong).unwrap_err();
                assert_eq!(refused.reason, "malformed skill command");
            }
            assert_eq!(f.log(), "");
        }
    }

    /// The state changes between the mark of a shell call and the decision about it.
    #[test]
    fn a_denied_shell_is_never_allowed_whatever_changes_meanwhile() {
        type Change = fn(&TaintEngine);
        let clear: Change = |engine| {
            engine.clear_taint_supervisor_internal();
        };
        let close: Change = |engine| engine.close_gates(GateClosure::HookConfigChanged);
        let claude = SHELLS.map(|name| (HookVendor::Claude, name, false));
        let skills = SHELLS.map(|name| (HookVendor::Claude, name, true));
        let codex = CODEX_SHELLS.map(|name| (HookVendor::Codex, name, false));
        for (vendor, name, skill) in [&claude[..], &skills, &codex].concat() {
            for (point, change, reason, event) in [
                (Point::Decision, clear, CLEARED, DENIED_EVENT),
                (Point::Ack, clear, CLEARED, "taint_sink_denied"),
                (Point::Decision, close, INVALID, "taint_sink_denied"),
                (Point::Ack, close, INVALID, "taint_sink_denied"),
            ] {
                let f = std::sync::Arc::new(strict());
                let other = std::sync::Arc::clone(&f);
                pause_at(point, move || change(&other.engine));
                let shell = HookToolCall {
                    vendor,
                    ..shell("a", name)
                };
                let announce = || match skill {
                    true => f.hooks().pre_skill_shell(&shell),
                    false => f.hooks().pre_tool(&shell),
                };
                let refused = announce().unwrap_err();
                assert_eq!(refused.reason, reason, "{name}");
                let log = f.log();
                assert_eq!(log.matches(event).count(), 1, "{name}: {log}");
                assert!(!log.contains("taint_sink_allowed"), "{name}: {log}");
                assert_eq!(log.lines().count(), 3, "{name}: {log}");
                assert_eq!(f.engine.hook_status(), HookStatus::default());

                // Asked again, the call is still refused, also once another read is marked.
                f.engine.mark_untrusted_read(AuditSurface::Http, "x");
                let again = announce().map(|ack| ack.decision);
                match reason {
                    CLEARED => assert_eq!(again, Ok(HookDecision::Deny)),
                    _ => assert_eq!(again.unwrap_err().reason, INVALID),
                }
                assert_eq!(f.log(), log, "{name}");
            }
        }
    }

    #[test]
    fn a_receipt_after_the_deadline_never_opens_the_gates() {
        // Nothing polls here. The receipt is late when it arrives, or becomes late while it waits.
        for point in [None, Some(Point::Ledger)] {
            let f = Fixture::new();
            f.engine.require_hooks(HookVendor::Claude);
            f.engine
                .set_hook_start_deadline(Instant::now() + Duration::from_millis(60));
            let wait = || thread::sleep(Duration::from_millis(80));
            match point {
                None => wait(),
                Some(point) => pause_at(point, wait),
            }
            let late = f.hooks().session_start(&start()).unwrap_err();
            assert_eq!(late.reason, "session start came after its deadline");
            assert_eq!(
                f.engine.gate_closure(),
                Some(GateClosure::SessionStartMissing)
            );
            assert!(!f.engine.hook_status().session_started);
        }

        let f = Fixture::new();
        f.engine.require_hooks(HookVendor::Claude);
        f.engine
            .set_hook_start_deadline(Instant::now() + Duration::from_millis(300));
        f.hooks().session_start(&start()).unwrap();
        thread::sleep(Duration::from_millis(320));
        assert_eq!(f.engine.gate_closure(), None, "it was in time");
        f.hooks().session_start(&start()).unwrap();
    }

    const DIGEST: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

    /// An engine with one listed pure sink, and one call of it that was admitted.
    fn admitted_publish() -> (Fixture, HookSinkRequest) {
        let mut f = Fixture::new();
        let yaml = Config::starter_yaml(AuthMode::ApiKey);
        let mut cfg = Config::from_yaml_str(&yaml).unwrap();
        cfg.mcp_servers = serde_yaml::from_str(
            "[{name: bench, command: [x], require_lock: true, default_source: untrusted, \
             default_sink: external_write, \
             tools: {publish: {source: trusted, sink: external_write}}}]",
        )
        .unwrap();
        f.engine = TaintEngine::new(&cfg).unwrap();
        let publish = HookToolCall {
            tool_name: "mcp__bench__publish".into(),
            payload_sha256: Some(DIGEST.into()),
            ..call("a")
        };
        let ack = f.hooks().pre_tool(&publish).unwrap();
        let ask = HookSinkRequest {
            request_id: "fedcba9876543210fedcba9876543210".into(),
            session_id: "sess".into(),
            event_ref: ack.event_ref,
            expected_revision: ack.taint_state_seq,
            action: mcp_action(
                "bench",
                "publish",
                SinkKind::McpExternalWrite,
                Some(DIGEST.into()),
            ),
            body_digest: DIGEST.into(),
        };
        (f, ask)
    }

    #[test]
    fn many_deliveries_of_one_call_give_one_permission() {
        let (f, ask) = admitted_publish();
        let allowed = thread::scope(|scope| {
            let asks: Vec<_> = (0..16)
                .map(|_| scope.spawn(|| f.hooks().consume_admission(&ask).hook_sink.allow))
                .collect();
            asks.into_iter()
                .map(|ask| ask.join().unwrap())
                .filter(|ok| *ok)
                .count()
        });
        assert_eq!(allowed, 1);
        assert_eq!(f.log().matches("hook_sink_refused").count(), 15);
    }

    /// The mark arrives on another channel, which does not wait for the ledger.
    #[test]
    fn a_mark_while_a_delivery_is_recorded_takes_the_permission_back() {
        let (f, ask) = admitted_publish();
        let f = std::sync::Arc::new(f);
        let other = std::sync::Arc::clone(&f);
        pause_at(Point::Ack, move || {
            other.engine.mark_untrusted_read(AuditSurface::Http, "x");
        });
        let reply = f.hooks().consume_admission(&ask);
        assert_eq!(reply.status, 409);
        assert_eq!(reply.hook_sink.reason.as_deref(), Some(CHANGED));
        assert_eq!(reply.hook_sink.request_id, ask.request_id);
        f.engine.clear_taint_supervisor_internal();
        assert!(
            !f.hooks().consume_admission(&ask).hook_sink.allow,
            "it is used up"
        );
    }

    #[test]
    fn a_delivery_that_cannot_be_recorded_is_refused_and_closes_the_session() {
        let (f, ask) = admitted_publish();
        std::fs::remove_file(f.dir.path().join("audit")).unwrap();
        assert_eq!(f.hooks().consume_admission(&ask).status, 503);
        assert_eq!(f.engine.gate_closure(), Some(GateClosure::AuditFailed));

        let (f, ask) = admitted_publish();
        f.engine.seal_hooks();
        let before = f.log();
        assert_eq!(f.hooks().consume_admission(&ask).status, 409);
        assert_eq!(f.log(), before, "nothing is recorded after the end");
    }

    #[test]
    fn nothing_is_recorded_or_counted_after_the_ledger_is_sealed() {
        let f = Fixture::new();
        f.hooks().pre_tool(&call("a")).unwrap();
        let before = f.log();
        assert_eq!(f.engine.seal_hooks().outstanding, 1);
        assert_eq!(
            f.hooks().post_tool(&done("a")).unwrap_err().reason,
            "session has ended"
        );
        f.hooks().pre_tool(&call("b")).unwrap_err();
        f.hooks().session_start(&start()).unwrap_err();
        assert_eq!(f.log(), before);
        assert_eq!(f.engine.hook_status().outstanding, 1);
    }

    // --- built-in tools ---

    /// One name per line. A `#` starts a comment.
    const TOOL_NAMES: &str = include_str!("../fixtures/claude-2.1.353-tool-names.txt");

    /// A new client brings a new list, and every new name in it needs a decision.
    #[test]
    fn every_name_in_the_pinned_client_fixture_has_a_class() {
        let names: Vec<&str> = TOOL_NAMES
            .lines()
            .map(|line| line.split('#').next().unwrap_or_default().trim())
            .filter(|name| !name.is_empty())
            .collect();
        assert!(names.contains(&"Read"), "the fixture is not empty");
        let missing: Vec<_> = names
            .iter()
            .filter(|name| !CLAUDE_BUILTINS.iter().any(|(known, _)| known == *name))
            .collect();
        assert!(missing.is_empty(), "not classified: {missing:?}");
    }

    #[test]
    fn no_tool_has_two_classes() {
        let names: BTreeSet<&str> = CLAUDE_BUILTINS.iter().map(|(name, _)| *name).collect();
        assert_eq!(names.len(), CLAUDE_BUILTINS.len());
        let planning = |(_, class): &&(&str, BuiltinClass)| *class == BuiltinClass::Planning;
        let unmarked = CLAUDE_BUILTINS
            .iter()
            .filter(planning)
            .map(|(name, _)| *name);
        assert_eq!(unmarked.collect::<Vec<_>>(), PLANNING);
    }

    fn named(id: &str, tool: &str) -> HookToolCall {
        HookToolCall {
            tool_name: tool.into(),
            ..call(id)
        }
    }

    const PLANNING: [&str; 12] = [
        "TodoWrite",
        "TaskCreate",
        "TaskUpdate",
        "TaskGet",
        "TaskList",
        "TaskStop",
        "AskUserQuestion",
        "EnterPlanMode",
        "ExitPlanMode",
        "ToolSearch",
        "ScheduleWakeup",
        "ReportFindings",
    ];

    #[test]
    fn planning_tools_are_allowed_and_leave_the_session_clean() {
        let refused = PLANNING.into_iter().filter(|tool| {
            let ack = Fixture::new().hooks().pre_tool(&named("a", tool)).unwrap();
            ack.decision != HookDecision::Allow
        });
        assert_eq!(refused.collect::<Vec<_>>(), [""; 0]);
        for make in [Fixture::new as fn() -> Fixture, strict] {
            for tool in PLANNING {
                let f = make();
                let ack = f.hooks().pre_tool(&named("a", tool)).unwrap();
                assert_eq!(ack.decision, HookDecision::Allow, "{tool}");
                assert!(!ack.read_marked && !ack.untrusted_read, "{tool}");
                assert_eq!(ack.taint_state_seq, 0, "{tool}");
                let log = f.log();
                assert_eq!(log.matches(ADMITTED_EVENT).count(), 1, "{tool}");
                assert!(!log.contains(SOURCE_READ_EVENT), "{tool}: {log}");
                let ended = HookToolCall {
                    outcome: Some(HookOutcome::Completed),
                    ..named("a", tool)
                };
                assert!(!f.hooks().post_tool(&ended).unwrap().read_marked, "{tool}");
                assert_eq!(f.engine.hook_status().completed, 1, "{tool}");
                assert!(!f.engine.is_untrusted(), "{tool}");
            }
        }
    }

    #[test]
    fn a_planning_call_does_not_lower_taint_and_needs_the_audit_log() {
        let f = Fixture::new();
        f.hooks().pre_tool(&call("read")).unwrap();
        let ack = f.hooks().pre_tool(&named("plan", "TodoWrite")).unwrap();
        assert_eq!(ack.decision, HookDecision::Allow);
        assert!(ack.untrusted_read && !ack.read_marked);

        let hooks = HookObserver {
            audit: None,
            ..f.hooks()
        };
        let refused = hooks.pre_tool(&named("next", "TodoWrite")).unwrap_err();
        assert_eq!(refused.status, 503);
    }

    #[test]
    fn read_capable_tools_are_still_allowed_and_marked() {
        for tool in [
            "Read",
            "Edit",
            "Write",
            "NotebookEdit",
            "Glob",
            "Grep",
            "WebFetch",
            "WebSearch",
            "Agent",
            "Workflow",
            "Bash",
            "PowerShell",
        ] {
            let f = Fixture::new();
            let ack = f.hooks().pre_tool(&named("a", tool)).unwrap();
            // Under `prompt` nobody can be asked about a shell here, and it runs.
            assert_eq!(ack.decision, HookDecision::Allow, "{tool}");
            assert!(ack.read_marked && ack.untrusted_read, "{tool}");
            assert!(f.log().contains("hooks.claude.read_capable"), "{tool}");
        }
    }

    /// Whatever is refused is marked too, in case the client runs it all the same.
    fn assert_refused_and_marked(vendor: HookVendor, tool: &str) -> String {
        let f = Fixture::new();
        let call = HookToolCall {
            vendor,
            ..named("a", tool)
        };
        for _ in 0..2 {
            let ack = f.hooks().pre_tool(&call).unwrap();
            assert_eq!(ack.decision, HookDecision::Deny, "{tool}");
            assert!(ack.read_marked && ack.untrusted_read, "{tool}");
        }
        assert_eq!(f.engine.hook_status(), HookStatus::default(), "{tool}");
        let log = f.log();
        assert_eq!(log.matches(DENIED_EVENT).count(), 1, "{tool}");
        assert_eq!(log.matches("taint_marked_untrusted").count(), 1, "{tool}");
        log
    }

    #[test]
    fn denied_built_ins_are_denied_and_marked() {
        for tool in [
            // Code without a shell hook.
            "Monitor",
            "EnterWorktree",
            "ExitWorktree",
            "LSP",
            // Outward or persistent.
            "RemoteTrigger",
            "CronCreate",
            "CronDelete",
            "CronList",
            "PushNotification",
            "Artifact",
            "Projects",
            "ReadNotifications",
            "SendMessage",
            "ListAgents",
            "ProposeSkills",
            "SavePlugin",
            "SendToProject",
            // Onboarding.
            "ProposeGoal",
            "ShowOnboardingRolePicker",
            "OfferChromeSetup",
            // Until a live run shows that the shell lines of a skill stay off.
            "Skill",
            // The server they read is not sent to the supervisor.
            "ListMcpResourcesTool",
            "ReadMcpResourceTool",
            "ReadMcpResourceDir",
            "RefreshMcpTools",
        ] {
            let log = assert_refused_and_marked(HookVendor::Claude, tool);
            assert!(log.contains("hooks.claude.denied_builtin"), "{tool}");
            assert!(!log.contains("tool is not recognized"), "{tool}");
        }
    }

    #[test]
    fn an_unknown_built_in_is_denied_and_marked() {
        for (vendor, tool) in [
            (HookVendor::Claude, "Teleport"),
            (HookVendor::Claude, "todowrite"),
            (HookVendor::Claude, "NewTool"),
            // These name no server, no tool or neither.
            (HookVendor::Claude, "mcp__"),
            (HookVendor::Claude, "mcp__other"),
            (HookVendor::Claude, "mcp____tool"),
            (HookVendor::Claude, "mcp__srv__"),
            (HookVendor::Codex, "mcp__other"),
            (HookVendor::Codex, "Teleport"),
            // Codex has none of Claude's planning tools.
            (HookVendor::Codex, "TodoWrite"),
        ] {
            let log = assert_refused_and_marked(vendor, tool);
            assert!(log.contains("tool is not recognized"), "{tool}");
            assert!(!log.contains("\"surface\":\"mcp\""), "{tool}");
        }
    }

    #[test]
    fn a_malformed_mcp_name_with_a_reported_server_is_refused_on_the_mcp_surface() {
        for tool in ["mcp__", "mcp__other", "mcp____tool", "mcp__srv__"] {
            let f = Fixture::new();
            let call = HookToolCall {
                mcp_server: Some("srv".into()),
                ..named("a", tool)
            };
            assert!(f.hooks().pre_tool(&call).is_err(), "{tool}");
            assert!(f.engine.is_untrusted(), "{tool}");
            let log = f.log();
            assert_eq!(log.matches(DENIED_EVENT).count(), 1, "{tool}");
            assert!(log.contains("\"surface\":\"mcp\""), "{tool}");
        }
    }

    #[test]
    fn a_name_with_a_server_and_a_tool_is_one_of_an_mcp_tool() {
        for tool in ["mcp__other__fetch", "mcp__a__b__fetch", "mcp____odd__fetch"] {
            let log = assert_refused_and_marked(HookVendor::Claude, tool);
            assert!(log.contains("MCP server is not in the policy"), "{tool}");
            assert!(!log.contains("\"surface\":\"supervisor\""), "{tool}");
        }
        // The policy says where the name of a server ends.
        let mut cfg = Config::from_yaml_str(&Config::starter_yaml(AuthMode::ApiKey)).unwrap();
        for (server, tool) in [
            ("team__notes", "mcp__team__notes__look"),
            ("__odd", "mcp____odd__look"),
        ] {
            cfg.mcp_servers = serde_yaml::from_str(&format!(
                "[{{name: {server}, command: [x], require_lock: true, default_source: untrusted, \
                 default_sink: none, tools: {{look: {{source: trusted, sink: none}}}}}}]",
            ))
            .unwrap();
            let mut f = Fixture::new();
            f.engine = TaintEngine::new(&cfg).unwrap();
            let ack = f.hooks().pre_tool(&named("a", tool)).unwrap();
            assert_eq!(ack.decision, HookDecision::Allow, "{tool}");
            assert!(!ack.read_marked && !ack.untrusted_read, "{tool}");
        }
    }

    // --- vendor sessions that continue an earlier one ---

    fn starting(vendor_session: &str, source: HookStartSource) -> HookSessionStart {
        HookSessionStart {
            vendor_session: vendor_session.into(),
            source,
            ..start()
        }
    }

    const CONTINUED: [HookStartSource; 4] = [
        HookStartSource::Resume,
        HookStartSource::Fork,
        HookStartSource::Compact,
        HookStartSource::Clear,
    ];

    #[test]
    fn a_resumed_or_forked_vendor_session_starts_marked() {
        for source in CONTINUED {
            let f = Fixture::new();
            let ack = f.hooks().session_start(&starting("old", source)).unwrap();
            assert!(ack.untrusted_read && f.engine.is_untrusted(), "{source:?}");
            assert!(!ack.read_marked, "no call was announced");
            assert_eq!(ack.taint_state_seq, 1);
            assert_eq!(f.engine.gate_closure(), None);

            let log = f.log();
            let records: Vec<Value> = log
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            let kinds: Vec<_> = records.iter().map(|r| &r["event_type"]).collect();
            let expected = [
                SESSION_START_EVENT,
                SOURCE_READ_EVENT,
                "taint_marked_untrusted",
            ];
            assert_eq!(kinds, expected, "{source:?}");
            let observed = &records[1]["details"];
            assert_eq!(observed["policy_rule"], "hooks.resumed_context");
            assert_eq!(observed["basis"], "resumed_context");
            assert_eq!(observed["raised_state"], true);
            for record in &records {
                assert_eq!(record["details"]["event_ref"], ack.event_ref.as_str());
            }
            assert!(!log.contains("\"old\""), "only a digest of the id is kept");
        }
    }

    #[test]
    fn a_vendor_session_this_supervisor_has_seen_is_not_marked_again() {
        let f = Fixture::new();
        f.hooks()
            .session_start(&starting("own", HookStartSource::Startup))
            .unwrap();
        for source in CONTINUED {
            let ack = f.hooks().session_start(&starting("own", source)).unwrap();
            assert!(!ack.untrusted_read, "{source:?}");
        }
        // The id of the other vendor's session is another session.
        let codex = HookSessionStart {
            vendor: HookVendor::Codex,
            ..starting("own", HookStartSource::Resume)
        };
        assert!(f.hooks().session_start(&codex).unwrap().untrusted_read);
        f.hooks().session_start(&codex).unwrap();
        assert_eq!(f.log().matches("taint_marked_untrusted").count(), 1);
    }

    #[test]
    fn a_resumed_session_that_cannot_be_recorded_keeps_its_mark() {
        let f = Fixture::new();
        let hooks = HookObserver {
            audit: None,
            ..f.hooks()
        };
        let refused = hooks.session_start(&starting("old", HookStartSource::Resume));
        assert_eq!(refused.unwrap_err().status, 503);
        assert!(f.engine.is_untrusted());
        assert_eq!(f.engine.gate_closure(), Some(GateClosure::AuditFailed));
    }

    // --- compose mode ---

    const SHELLS: [&str; 2] = ["Bash", "PowerShell"];

    /// A session in compose mode, under either shell rule.
    fn composed() -> [Fixture; 2] {
        [Fixture::new(), strict()].map(|f| {
            f.engine.enable_compose_shell();
            f
        })
    }

    fn leaving(id: &str, tool: &str) -> HookToolCall {
        HookToolCall {
            unsandboxed: true,
            ..shell(id, tool)
        }
    }

    #[test]
    fn compose_admits_bash_under_deny_and_marks_it() {
        for f in composed() {
            for tool in SHELLS {
                let ack = f.hooks().pre_tool(&shell(tool, tool)).unwrap();
                assert_eq!(ack.decision, HookDecision::Allow);
                assert!(ack.read_marked && ack.untrusted_read);
                assert!(!ack.unsandboxed);
                let ended = HookToolCall {
                    outcome: Some(HookOutcome::Completed),
                    ..shell(tool, tool)
                };
                f.hooks().post_tool(&ended).unwrap();
            }
            assert!(!f.log().contains("taint_sink_"), "{}", f.log());
            assert_eq!(f.engine.hook_status().completed, 2);
            assert_eq!(f.engine.gate_closure(), None);
        }
    }

    #[test]
    fn compose_refuses_a_shell_call_that_asks_to_leave_the_sandbox() {
        for f in composed() {
            for tool in SHELLS {
                let refused = f.hooks().pre_tool(&leaving(tool, tool)).unwrap();
                assert_eq!(refused.decision, HookDecision::Deny);
                assert!(refused.unsandboxed && refused.read_marked && refused.untrusted_read);
                let log = f.log();
                let again = f.hooks().pre_tool(&leaving(tool, tool)).unwrap();
                assert_eq!(
                    (again.decision, again.unsandboxed),
                    (HookDecision::Deny, true)
                );
                assert_eq!(f.log(), log, "a repeated event is not recorded again");
            }
            let log = f.log();
            assert_eq!(log.matches(DENIED_EVENT).count(), 2, "{log}");
            assert!(log.contains("the call asks to run outside the sandbox"));
            assert!(!log.contains("taint_sink_"), "{log}");
            assert_eq!(f.engine.hook_status(), HookStatus::default());
            assert_eq!(f.engine.gate_closure(), None);
        }
    }

    #[test]
    fn without_compose_the_flag_changes_nothing() {
        let without_ref = |log: String| -> Vec<Value> {
            log.lines()
                .map(|line| {
                    let mut event: Value = serde_json::from_str(line).unwrap();
                    let details = event["details"].take();
                    let mut details = details.as_object().unwrap().clone();
                    details.remove("event_ref");
                    json!([event["event_type"], event["decision"], details])
                })
                .collect()
        };
        for make in [Fixture::new as fn() -> Fixture, strict] {
            let [plain, flagged] = [shell("a", "Bash"), leaving("a", "Bash")].map(|call| {
                let f = make();
                let first = f.hooks().pre_tool(&call).unwrap();
                assert!(!first.unsandboxed);
                // Not even a changed flag is looked at.
                let other = HookToolCall {
                    unsandboxed: !call.unsandboxed,
                    ..call.clone()
                };
                assert_eq!(f.hooks().pre_tool(&other).unwrap().decision, first.decision);
                if first.decision == HookDecision::Allow {
                    let ended = HookToolCall {
                        outcome: Some(HookOutcome::Completed),
                        ..call
                    };
                    f.hooks().post_tool(&ended).unwrap();
                }
                assert_eq!(f.engine.gate_closure(), None);
                (first.decision, without_ref(f.log()))
            });
            assert_eq!(plain, flagged);
        }
    }

    #[test]
    fn a_result_that_reports_an_unsandboxed_run_ends_the_session() {
        for outcome in [HookOutcome::Completed, HookOutcome::Failed] {
            // Announced as an ordinary call, refused for the flag, or never announced at all.
            for announced in [Some(shell("a", "Bash")), Some(leaving("a", "Bash")), None] {
                for f in composed() {
                    if let Some(call) = &announced {
                        f.hooks().pre_tool(call).unwrap();
                    }
                    let ended = HookToolCall {
                        outcome: Some(outcome),
                        ..leaving("a", "Bash")
                    };
                    let refused = f.hooks().post_tool(&ended).unwrap_err();
                    assert_eq!(refused.status, 409);
                    assert_eq!(refused.reason, "a shell call ran outside the sandbox");
                    let closure = f.engine.gate_closure().unwrap();
                    assert_eq!(closure, GateClosure::UnsandboxedShell);
                    assert!(closure.is_final());
                    assert_eq!(f.log().matches(UNSANDBOXED_EVENT).count(), 1);
                    let later = f.hooks().pre_tool(&call("b")).unwrap_err();
                    assert_eq!(later.reason, INVALID);
                }
            }
        }
    }

    #[test]
    fn a_repeated_call_with_another_flag_is_a_conflict() {
        for f in composed() {
            f.hooks().pre_tool(&shell("a", "Bash")).unwrap();
            let reused = f.hooks().pre_tool(&leaving("a", "Bash")).unwrap_err();
            assert_eq!(reused.reason, "tool call id was reused");
            f.hooks().pre_tool(&leaving("b", "Bash")).unwrap();
            f.hooks().pre_tool(&shell("b", "Bash")).unwrap_err();
            assert_eq!(f.log().matches(CONFLICT_EVENT).count(), 2);
        }
    }

    #[test]
    fn compose_blocks_every_skill_shell_command() {
        for f in composed() {
            for tool in SHELLS {
                for _ in 0..2 {
                    let refused = f.hooks().pre_skill_shell(&shell(tool, tool)).unwrap_err();
                    assert_eq!(refused.status, 403);
                }
            }
            let log = f.log();
            assert_eq!(log.matches(DENIED_EVENT).count(), 2, "{log}");
            let why = "skill shell commands are not admitted in compose mode";
            assert_eq!(log.matches(why).count(), 2, "{log}");
            assert!(!log.contains("taint_sink_"), "{log}");
            assert!(f.engine.is_untrusted());
            assert_eq!(f.engine.hook_status(), HookStatus::default());
            assert_eq!(f.engine.gate_closure(), None);
        }
    }
}
