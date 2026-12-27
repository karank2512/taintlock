//! `taintlock hook-adapter`: the process a vendor CLI runs for each hook event.
//!
//! It checks one JSON object on stdin, sends the supervisor only identifiers and the tool name,
//! and lets the call continue only after a matching acknowledgement. Success is exit 0 with empty
//! stdout, which leaves the vendor's own permission rules in force. A policy refusal of a tool is
//! exit 0 with one fixed JSON object. Everything else is exit 2 with a fixed reason on stderr and
//! empty stdout. That includes the refusal of a skill's shell command, whose event is documented to
//! stop the command on exit 2. It never opens a file named in an event and never repeats any part of its input.
//!
//! The vendor decides whether to run this at all. If a hook is not registered, disabled, or not
//! offered for a tool, nothing here can notice.

use std::ffi::OsString;
use std::fmt;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use clap::{Args, Parser, ValueEnum};
use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

use crate::hook_policy::{
    builtin_class, is_event_ref, is_server_name, is_shell, is_tool_name, is_wire_id, names_server,
    BuiltinClass, HookAck, HookDecision, HookOp, HookOutcome, HookReply, HookSessionStart,
    HookToolCall, HookVendor, REQUEST_ID_BYTES,
};
use crate::ipc::{
    IpcOp, IpcRequest, IPC_SOCK_ENV, IPC_TOKEN_ENV, MAX_IPC_LINE_BYTES, SESSION_ID_ENV,
};
use crate::lockfile::sha256_hex;
use crate::taint::mint_random_hex_token;

pub const SUBCOMMAND: &str = "hook-adapter";
/// Exit code that both vendors treat as a block when stderr holds a reason.
pub const EXIT_BLOCK: u8 = 2;
/// Covers the whole process: reading stdin, the exchange, and writing the answer.
pub const DEFAULT_TIMEOUT_MS: u64 = 2000;
/// Must stay below [`VENDOR_TIMEOUT_SECS`], or the vendor would stop the adapter first.
const MAX_TIMEOUT_MS: u64 = 4500;
/// Most of the deadline that is kept for writing the answer.
const MAX_OUTPUT_RESERVE: Duration = Duration::from_millis(200);
/// Timeout written into generated vendor configuration.
pub const VENDOR_TIMEOUT_SECS: u64 = 5;

pub const MAX_PRE_BYTES: usize = 1024 * 1024;
pub const MAX_POST_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_JSON_DEPTH: usize = 64;

/// What the agent is told when the policy refuses its shell. It says why, so that nobody takes the
/// refusal for a fault that another attempt or another shell could get around.
pub const SHELL_DENIED: &str = "TaintLock policy disables every shell call in this session (shell_network_write: deny); do not retry it or use another shell";

/// What the agent is told when a session in compose mode refuses a call for that one parameter.
pub const UNSANDBOXED_DENIED: &str = "TaintLock refused this shell call: it asked to run outside the sandbox (dangerouslyDisableSandbox), which this session never allows; do not set that parameter";

const DENIED: &str = "TaintLock policy denied this call";

/// The parameter of a Claude Code shell call that asks to run it outside the vendor's sandbox. The
/// result of a call carries it too.
const UNSANDBOXED_KEY: &str = "dangerouslyDisableSandbox";

/// The only text ever written to stdout, with one of the three fixed reasons above.
fn denial(reason: &str) -> String {
    format!(
        r#"{{"hookSpecificOutput":{{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"{reason}"}}}}"#
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
pub enum HookEvent {
    #[value(name = "SessionStart")]
    SessionStart,
    #[value(name = "PreToolUse")]
    PreToolUse,
    #[value(name = "PostToolUse")]
    PostToolUse,
    /// The end of a tool that failed or was interrupted. Only Claude Code has it.
    #[value(name = "PostToolUseFailure")]
    PostToolUseFailure,
    /// A shell line in the text of a skill or custom command is about to run. No `PreToolUse` and
    /// no end is reported for it. Only Claude Code has it.
    #[value(name = "PreSkillShellCommand")]
    PreSkillShellCommand,
}

impl HookEvent {
    /// The events that are registered with `vendor`. No other event of it has a contract.
    pub fn of(vendor: HookVendor) -> &'static [Self] {
        match vendor {
            HookVendor::Claude => &[
                Self::SessionStart,
                Self::PreToolUse,
                Self::PostToolUse,
                Self::PostToolUseFailure,
                Self::PreSkillShellCommand,
            ],
            HookVendor::Codex => &[Self::SessionStart, Self::PreToolUse, Self::PostToolUse],
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::SessionStart => "SessionStart",
            Self::PreToolUse => "PreToolUse",
            Self::PostToolUse => "PostToolUse",
            Self::PostToolUseFailure => "PostToolUseFailure",
            Self::PreSkillShellCommand => "PreSkillShellCommand",
        }
    }

    fn max_bytes(self) -> usize {
        match self {
            Self::SessionStart | Self::PreToolUse | Self::PreSkillShellCommand => MAX_PRE_BYTES,
            Self::PostToolUse | Self::PostToolUseFailure => MAX_POST_BYTES,
        }
    }
}

#[derive(Debug, Clone, Args)]
pub struct HookAdapterArgs {
    /// Vendor CLI that runs this hook.
    #[arg(long, value_enum)]
    pub vendor: HookVendor,

    /// Hook event this process handles. It must match the event on stdin.
    #[arg(long, value_enum)]
    pub event: HookEvent,

    /// Deadline in milliseconds for the whole process, below the 5 second vendor timeout.
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_MS,
          value_parser = clap::value_parser!(u64).range(1..=MAX_TIMEOUT_MS))]
    pub timeout_ms: u64,
}

/// Why a call is blocked. Each reason is fixed text, so no input can reach the vendor or a log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    Arguments,
    Environment,
    Input,
    TooLarge,
    Json,
    Contract,
    Timeout,
    Ipc,
    Refused,
    Ack,
    Output,
    Internal,
}

impl Fault {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Arguments => "TaintLock hook blocked: invalid adapter arguments",
            Self::Environment => "TaintLock hook blocked: supervisor session is not configured",
            Self::Input => "TaintLock hook blocked: hook input could not be read",
            Self::TooLarge => "TaintLock hook blocked: hook input is too large",
            Self::Json => "TaintLock hook blocked: hook input is not one strict JSON object",
            Self::Contract => {
                "TaintLock hook blocked: hook input does not match the event contract"
            }
            Self::Timeout => "TaintLock hook blocked: deadline exceeded",
            Self::Ipc => "TaintLock hook blocked: supervisor is not reachable",
            Self::Refused => "TaintLock hook blocked: supervisor did not accept the event",
            Self::Ack => "TaintLock hook blocked: supervisor acknowledgement is not valid",
            Self::Output => "TaintLock hook blocked: decision could not be written",
            Self::Internal => "TaintLock hook blocked: internal adapter error",
        }
    }
}

/// How a refusal by the policy is told to the vendor. The adapter derives it from the event it
/// handles and from fixed fields of the answer, never from text it was sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Denial {
    Tool,
    Shell,
    SkillShell,
    /// The call asks to leave the vendor's sandbox, in a session where that sandbox is required.
    Unsandboxed,
}

impl Denial {
    fn of(op: &IpcOp, ack: &HookAck) -> Self {
        match op {
            IpcOp::ObserveHookRead(call) if ack.unsandboxed && call.unsandboxed => {
                Self::Unsandboxed
            }
            IpcOp::ObserveHookSkillShell(_) => Self::SkillShell,
            // A remote call or a recorded review is refused under every policy.
            IpcOp::ObserveHookRead(call)
                if is_shell(call.vendor, &call.tool_name)
                    && !call.remote_target
                    && !call.review_only =>
            {
                Self::Shell
            }
            _ => Self::Tool,
        }
    }

    /// The line on stdout, or `None` if this refusal is an exit code and a line on stderr.
    pub(crate) fn output(self) -> Option<String> {
        match self {
            Self::Tool => Some(denial(DENIED)),
            Self::Shell => Some(denial(SHELL_DENIED)),
            Self::Unsandboxed => Some(denial(UNSANDBOXED_DENIED)),
            Self::SkillShell => None,
        }
    }
}

type Checked<T> = std::result::Result<T, Fault>;

// ---------------------------------------------------------------------------------------------
// Process entry
// ---------------------------------------------------------------------------------------------

/// Handle `taintlock hook-adapter ...` before the regular command line parser does. Its errors,
/// and `--help`, would otherwise exit with codes or stdout text that a vendor reads differently.
pub fn intercept(argv: impl IntoIterator<Item = OsString>) -> Option<u8> {
    #[derive(Parser)]
    #[command(name = "taintlock hook-adapter", disable_help_flag = true)]
    struct Direct {
        #[command(flatten)]
        args: HookAdapterArgs,
    }

    let mut argv = argv.into_iter().skip(1).peekable();
    if argv.peek().is_none_or(|first| first != SUBCOMMAND) {
        return None;
    }
    Some(match Direct::try_parse_from(argv) {
        Ok(direct) => run(&direct.args),
        Err(_) if end_process_after(Duration::from_millis(DEFAULT_TIMEOUT_MS)) => {
            block(Fault::Arguments)
        }
        Err(_) => EXIT_BLOCK,
    })
}

fn block(fault: Fault) -> u8 {
    let _ = writeln!(io::stderr(), "{}", fault.reason());
    EXIT_BLOCK
}

/// End the process with the blocking exit code after `limit`, whatever it is doing then. A write
/// to a full pipe that nobody reads never returns, so no other thread can be relied on for this.
/// Returns whether the watchdog runs.
fn end_process_after(limit: Duration) -> bool {
    let watchdog = thread::Builder::new().spawn(move || {
        thread::sleep(limit);
        std::process::exit(i32::from(EXIT_BLOCK));
    });
    watchdog.is_ok()
}

/// Run one event. The watchdog bounds all of it. Reading stdin and the socket can block forever,
/// so they happen on a worker thread that is abandoned a little earlier, which leaves time to say
/// why the call is blocked.
pub fn run(args: &HookAdapterArgs) -> u8 {
    let (vendor, event) = (args.vendor, args.event);
    let deadline = Duration::from_millis(args.timeout_ms);
    if !end_process_after(deadline) {
        return EXIT_BLOCK;
    }
    let exchange_limit = deadline - MAX_OUTPUT_RESERVE.min(deadline / 4);
    let (tx, rx) = mpsc::channel();
    let worker = thread::Builder::new().spawn(move || {
        let _ = tx.send(exchange(vendor, event));
    });
    if worker.is_err() {
        return block(Fault::Internal);
    }
    let outcome = match rx.recv_timeout(exchange_limit) {
        Ok(outcome) => outcome,
        Err(mpsc::RecvTimeoutError::Timeout) => Err(Fault::Timeout),
        // The worker panicked.
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(Fault::Internal),
    };
    match outcome {
        Ok(None) => 0,
        Ok(Some(denied)) => match denied.output() {
            Some(line) => {
                let mut stdout = io::stdout().lock();
                match writeln!(stdout, "{line}").and_then(|()| stdout.flush()) {
                    Ok(()) => 0,
                    Err(_) => block(Fault::Output),
                }
            }
            None => {
                let _ = writeln!(io::stderr(), "{SHELL_DENIED}");
                EXIT_BLOCK
            }
        },
        Err(fault) => block(fault),
    }
}

/// Report one event. `None` lets the call continue.
fn exchange(vendor: HookVendor, event: HookEvent) -> Checked<Option<Denial>> {
    let input = read_bounded(io::stdin().lock(), event.max_bytes())?;
    let session = SessionEnv::load()?;
    let request_id = mint_random_hex_token(REQUEST_ID_BYTES).map_err(|_| Fault::Internal)?;
    let op = parse_event(vendor, event, &input, &session.id, &request_id)?;
    let ack = session.send(&op)?;
    verify_ack(&op, &ack, &session.id, &request_id)?;
    Ok(match ack.decision {
        HookDecision::Allow => None,
        HookDecision::Deny => Some(Denial::of(&op, &ack)),
    })
}

fn read_bounded(reader: impl Read, limit: usize) -> Checked<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Fault::Input)?;
    if bytes.len() > limit {
        return Err(Fault::TooLarge);
    }
    Ok(bytes)
}

struct SessionEnv {
    socket: String,
    token: String,
    id: String,
}

impl SessionEnv {
    fn load() -> Checked<Self> {
        let var = |name| {
            std::env::var(name)
                .ok()
                .filter(|value| !value.trim().is_empty())
                .ok_or(Fault::Environment)
        };
        let session = Self {
            socket: var(IPC_SOCK_ENV)?,
            token: var(IPC_TOKEN_ENV)?,
            id: var(SESSION_ID_ENV)?,
        };
        if !Path::new(&session.socket).is_absolute() || !is_wire_id(&session.id) {
            return Err(Fault::Environment);
        }
        Ok(session)
    }

    fn send(&self, op: &IpcOp) -> Checked<HookAck> {
        let mut request = serde_json::to_vec(&IpcRequest {
            token: self.token.clone(),
            op: op.clone(),
        })
        .map_err(|_| Fault::Internal)?;
        request.push(b'\n');

        let mut stream = UnixStream::connect(&self.socket).map_err(|_| Fault::Ipc)?;
        stream.write_all(&request).map_err(|_| Fault::Ipc)?;
        // The supervisor closes the connection after its one answer.
        let reply = read_bounded(&stream, MAX_IPC_LINE_BYTES).map_err(|fault| match fault {
            Fault::TooLarge => Fault::Ack,
            _ => Fault::Ipc,
        })?;
        if reply.is_empty() {
            return Err(Fault::Ipc);
        }
        parse_reply(&reply)
    }
}

/// Accept exactly one newline-terminated answer of the shape only hook requests get. Any other
/// field, known to other operations or not, makes it invalid.
fn parse_reply(reply: &[u8]) -> Checked<HookAck> {
    let line = reply.strip_suffix(b"\n").ok_or(Fault::Ack)?;
    let value = parse_strict_object(line).map_err(|_| Fault::Ack)?;
    match value.get("status").and_then(Value::as_u64) {
        Some(200) => serde_json::from_value::<HookReply>(Value::Object(value))
            .map(|reply| reply.hook)
            .map_err(|_| Fault::Ack),
        Some(_) => Err(Fault::Refused),
        None => Err(Fault::Ack),
    }
}

/// Whether `ack` answers this very request, and says nothing that cannot be true of it.
fn verify_ack(op: &IpcOp, ack: &HookAck, session_id: &str, request_id: &str) -> Checked<()> {
    let allowed = ack.decision == HookDecision::Allow;
    // Whether such a call can be allowed at all. Neither of the two flags is ever admitted.
    let admissible = |call: &HookToolCall| {
        let known = match builtin_class(call.vendor, &call.tool_name) {
            Some(class) => class.refusal().is_none(),
            None => call.tool_name.starts_with("mcp__"),
        };
        known && !call.remote_target && !call.review_only
    };
    // An allowed planning call is never marked. Every other built-in tool is, known or not. Only the
    // supervisor has the policy that says whether an MCP call is.
    let marks_fit = |call: &HookToolCall| match builtin_class(call.vendor, &call.tool_name) {
        Some(BuiltinClass::Planning) => allowed && !ack.read_marked,
        None if call.tool_name.starts_with("mcp__") => true,
        _ => ack.read_marked,
    };
    // The supervisor refuses a call that names two servers, so no answer to one can be true.
    let fits = |call: &HookToolCall| {
        let server = call.mcp_server.as_deref();
        server.is_none_or(|server| names_server(&call.tool_name, server))
    };
    let (expected, consistent) = match op {
        IpcOp::ObserveHookSessionStart(_) => {
            (HookOp::ObserveHookSessionStart, allowed && !ack.read_marked)
        }
        IpcOp::ObserveHookRead(call) => (
            HookOp::ObserveHookRead,
            fits(call)
                && (admissible(call) || !allowed)
                && marks_fit(call)
                && (ack.untrusted_read || !ack.read_marked),
        ),
        // Always the built-in shell, so it is always marked.
        IpcOp::ObserveHookSkillShell(call) => (
            HookOp::ObserveHookSkillShell,
            is_shell(call.vendor, &call.tool_name) && ack.read_marked && ack.untrusted_read,
        ),
        IpcOp::ObserveHookPostTool(call) => (
            HookOp::ObserveHookPostTool,
            // Only a call that is about to run can be denied, and only an admitted one can end.
            fits(call) && allowed && admissible(call) && marks_fit(call),
        ),
        _ => return Err(Fault::Internal),
    };
    // Every mark raises the revision, so neither can be true of a session at revision 0.
    let revised = ack.taint_state_seq > 0 || !(ack.untrusted_read || ack.read_marked);
    if ack.request_id == request_id
        && ack.op == expected
        && ack.event == expected.event()
        && ack.session_id == session_id
        && is_event_ref(&ack.event_ref)
        && consistent
        && revised
    {
        Ok(())
    } else {
        Err(Fault::Ack)
    }
}

// ---------------------------------------------------------------------------------------------
// Event contracts: Claude Code 2.1.353 and Codex CLI 0.179.0
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Kind {
    Text,
    TextOrNull,
    /// Short printable ASCII.
    Id,
    ToolName,
    AbsolutePath,
    ClaudeMode,
    CodexMode,
    StartSource,
    SkillInvoker,
    Bool,
    Number,
    Object,
    Texts,
    Any,
}

struct Field {
    name: &'static str,
    kind: Kind,
    required: bool,
}

const fn must(name: &'static str, kind: Kind) -> Field {
    Field {
        name,
        kind,
        required: true,
    }
}

const fn may(name: &'static str, kind: Kind) -> Field {
    Field {
        name,
        kind,
        required: false,
    }
}

const CLAUDE_COMMON: &[Field] = &[
    must("session_id", Kind::Id),
    must("transcript_path", Kind::Text),
    must("cwd", Kind::AbsolutePath),
    must("hook_event_name", Kind::Text),
    may("permission_mode", Kind::ClaudeMode),
    may("prompt_id", Kind::Text),
    may("scratchpad_dir", Kind::Text),
    may("agent_id", Kind::Id),
    may("agent_type", Kind::Text),
    may("model", Kind::Text),
    may("effort", Kind::Object),
    may("context_window", Kind::Object),
];
const CLAUDE_START: &[Field] = &[
    must("source", Kind::StartSource),
    may("session_title", Kind::Text),
    may("seconds_since_last_response", Kind::Number),
    may("context_tokens", Kind::Number),
    may("prompt_cache_likely_expired", Kind::Bool),
    may("estimated_cache_write_usd", Kind::Number),
];
/// Sent only by a session that continues an earlier one.
const CLAUDE_CONTINUED: [&str; 4] = [
    "seconds_since_last_response",
    "context_tokens",
    "prompt_cache_likely_expired",
    "estimated_cache_write_usd",
];
const CLAUDE_TOOL: &[Field] = &[
    must("tool_name", Kind::ToolName),
    must("tool_use_id", Kind::Id),
    must("tool_input", Kind::Object),
    may("mcp_server", Kind::Object),
];
const CLAUDE_POST: &[Field] = &[
    must("tool_response", Kind::Any),
    may("duration_ms", Kind::Number),
];
/// `error` can quote what the tool read or printed. It has to be there, and is not looked at.
const CLAUDE_FAILURE: &[Field] = &[
    must("error", Kind::Text),
    may("is_interrupt", Kind::Bool),
    may("duration_ms", Kind::Number),
];

/// Which skill the command stands in. It is checked and not sent on.
const CLAUDE_SKILL: &[Field] = &[
    must("command_name", Kind::Text),
    must("command_source", Kind::Text),
    must("invoked_by", Kind::SkillInvoker),
];

const CODEX_COMMON: &[Field] = &[
    must("session_id", Kind::Id),
    must("transcript_path", Kind::TextOrNull),
    must("cwd", Kind::AbsolutePath),
    must("hook_event_name", Kind::Text),
    must("model", Kind::Id),
    must("permission_mode", Kind::CodexMode),
];
const CODEX_START: &[Field] = &[must("source", Kind::StartSource)];
const CODEX_TOOL: &[Field] = &[
    must("turn_id", Kind::Id),
    must("tool_name", Kind::ToolName),
    must("tool_use_id", Kind::Id),
    must("tool_input", Kind::Any),
    may("agent_id", Kind::Id),
    may("agent_type", Kind::Text),
    may("parent_tool_use_id", Kind::Text),
    may("workspace_cwd", Kind::Text),
    may("workspace_roots", Kind::Texts),
    may("tool_target_is_remote", Kind::Bool),
];
const CODEX_PRE: &[Field] = &[may("review_only", Kind::Bool)];
const CODEX_POST: &[Field] = &[must("tool_response", Kind::Any)];

/// The fields of `event`, or `None` if `vendor` does not have it.
fn contract(vendor: HookVendor, event: HookEvent) -> Option<[&'static [Field]; 3]> {
    use HookEvent::{
        PostToolUse, PostToolUseFailure, PreSkillShellCommand, PreToolUse, SessionStart,
    };
    Some(match (vendor, event) {
        (HookVendor::Claude, SessionStart) => [CLAUDE_COMMON, CLAUDE_START, &[]],
        (HookVendor::Claude, PreToolUse) => [CLAUDE_COMMON, CLAUDE_TOOL, &[]],
        (HookVendor::Claude, PostToolUse) => [CLAUDE_COMMON, CLAUDE_TOOL, CLAUDE_POST],
        (HookVendor::Claude, PostToolUseFailure) => [CLAUDE_COMMON, CLAUDE_TOOL, CLAUDE_FAILURE],
        (HookVendor::Claude, PreSkillShellCommand) => [CLAUDE_COMMON, CLAUDE_TOOL, CLAUDE_SKILL],
        (HookVendor::Codex, SessionStart) => [CODEX_COMMON, CODEX_START, &[]],
        (HookVendor::Codex, PreToolUse) => [CODEX_COMMON, CODEX_TOOL, CODEX_PRE],
        (HookVendor::Codex, PostToolUse) => [CODEX_COMMON, CODEX_TOOL, CODEX_POST],
        (HookVendor::Codex, PostToolUseFailure | PreSkillShellCommand) => return None,
    })
}

/// String arguments a built-in tool cannot work without. The second list must be absolute paths.
fn tool_arguments(
    vendor: HookVendor,
    tool: &str,
) -> (&'static [&'static str], &'static [&'static str]) {
    match (vendor, tool) {
        (HookVendor::Claude, "Read" | "Edit" | "Write") => (&[], &["file_path"]),
        (HookVendor::Claude, "NotebookEdit") => (&[], &["notebook_path"]),
        (HookVendor::Claude, "Glob" | "Grep") => (&["pattern"], &[]),
        (HookVendor::Claude, "Bash" | "PowerShell") => (&["command"], &[]),
        (HookVendor::Claude, "WebFetch") => (&["url", "prompt"], &[]),
        (HookVendor::Claude, "WebSearch") => (&["query"], &[]),
        (HookVendor::Claude, "Agent") => (&["prompt"], &[]),
        (HookVendor::Codex, "Bash" | "apply_patch") => (&["command"], &[]),
        _ => (&[], &[]),
    }
}

fn matches_kind(kind: Kind, value: &Value) -> bool {
    let one_of = |set: &[&str]| value.as_str().is_some_and(|s| set.contains(&s));
    match kind {
        Kind::Text => value.is_string(),
        Kind::TextOrNull => value.is_string() || value.is_null(),
        Kind::Id => value.as_str().is_some_and(is_wire_id),
        Kind::ToolName => value.as_str().is_some_and(is_tool_name),
        Kind::AbsolutePath => value.as_str().is_some_and(is_absolute),
        Kind::ClaudeMode => one_of(&[
            "default",
            "acceptEdits",
            "plan",
            "auto",
            "dontAsk",
            "bypassPermissions",
        ]),
        Kind::CodexMode => one_of(&[
            "default",
            "acceptEdits",
            "plan",
            "dontAsk",
            "bypassPermissions",
        ]),
        Kind::StartSource => one_of(&["startup", "resume", "clear", "compact", "fork"]),
        Kind::SkillInvoker => one_of(&["user", "claude", "other"]),
        Kind::Bool => value.is_boolean(),
        Kind::Number => value.is_number(),
        Kind::Object => value.is_object(),
        Kind::Texts => value
            .as_array()
            .is_some_and(|items| items.iter().all(Value::is_string)),
        Kind::Any => true,
    }
}

fn is_absolute(path: &str) -> bool {
    path.starts_with('/') && !path.contains('\0')
}

/// Validate one event and reduce it to what the supervisor needs.
pub fn parse_event(
    vendor: HookVendor,
    event: HookEvent,
    input: &[u8],
    session_id: &str,
    request_id: &str,
) -> Checked<IpcOp> {
    let object = parse_strict_object(input).map_err(|_| Fault::Json)?;
    let fields = contract(vendor, event).ok_or(Fault::Contract)?;
    let known = || fields.iter().flat_map(|group| group.iter());
    if known().any(|f| f.required && !object.contains_key(f.name)) {
        return Err(Fault::Contract);
    }
    let accepted = |(name, value): (&String, &Value)| {
        known().any(|field| field.name == name && matches_kind(field.kind, value))
    };
    if !object.iter().all(accepted) {
        return Err(Fault::Contract);
    }
    let text = |name: &str| object.get(name).and_then(Value::as_str);
    let owned = |name: &str| text(name).map(str::to_string);
    let flag = |name: &str| object.get(name).and_then(Value::as_bool).unwrap_or(false);
    let needed = |name: &str| owned(name).ok_or(Fault::Contract);
    if text("hook_event_name") != Some(event.as_str()) {
        return Err(Fault::Contract);
    }

    if event == HookEvent::SessionStart {
        let continued = |name| object.contains_key(name);
        if text("source") == Some("startup") && CLAUDE_CONTINUED.into_iter().any(continued) {
            return Err(Fault::Contract);
        }
        let source = object.get("source").cloned().unwrap_or_default();
        return Ok(IpcOp::ObserveHookSessionStart(HookSessionStart {
            request_id: request_id.to_string(),
            vendor,
            session_id: session_id.to_string(),
            vendor_session: needed("session_id")?,
            source: serde_json::from_value(source).map_err(|_| Fault::Contract)?,
        }));
    }

    let tool_name = needed("tool_name")?;
    if event == HookEvent::PreSkillShellCommand && !is_shell(vendor, &tool_name) {
        return Err(Fault::Contract);
    }
    let argument = |name: &str| object["tool_input"].get(name).and_then(Value::as_str);
    let (texts, paths) = tool_arguments(vendor, &tool_name);
    if !texts.iter().all(|name| argument(name).is_some())
        || !paths
            .iter()
            .all(|name| argument(name).is_some_and(is_absolute))
    {
        return Err(Fault::Contract);
    }
    // Anything but a literal `false` counts, so an odd value is never taken for harmless.
    let flagged = |field: &str| {
        let value = object.get(field).and_then(|v| v.get(UNSANDBOXED_KEY));
        value.is_some_and(|value| value != &Value::Bool(false))
    };
    let call = HookToolCall {
        request_id: request_id.to_string(),
        vendor,
        session_id: session_id.to_string(),
        vendor_session: needed("session_id")?,
        turn: owned("turn_id"),
        agent: owned("agent_id"),
        tool_use_id: needed("tool_use_id")?,
        unsandboxed: vendor == HookVendor::Claude
            && is_shell(vendor, &tool_name)
            && (flagged("tool_input") || flagged("tool_response")),
        payload_sha256: publish_payload_sha256(&tool_name, &object["tool_input"]),
        tool_name,
        mcp_server: object.get("mcp_server").map(server_identity).transpose()?,
        remote_target: flag("tool_target_is_remote"),
        review_only: flag("review_only"),
        outcome: match event {
            HookEvent::PostToolUseFailure if flag("is_interrupt") => Some(HookOutcome::Interrupted),
            HookEvent::PostToolUseFailure => Some(HookOutcome::Failed),
            _ => object.get("tool_response").map(reported_outcome),
        },
    };
    // Both ways a call can end are one operation for the supervisor, told apart by the outcome.
    Ok(match event {
        HookEvent::PostToolUse | HookEvent::PostToolUseFailure => IpcOp::ObserveHookPostTool(call),
        HookEvent::PreSkillShellCommand => IpcOp::ObserveHookSkillShell(call),
        _ => IpcOp::ObserveHookRead(call),
    })
}

/// Digest of the decoded publication text for the fixed `{ "text": "..." }` MCP schema.
/// Raw arguments are never sent to the supervisor or written to the audit log.
fn publish_payload_sha256(tool_name: &str, tool_input: &Value) -> Option<String> {
    if !tool_name.starts_with("mcp__") {
        return None;
    }
    let map = tool_input.as_object()?;
    if map.len() != 1 {
        return None;
    }
    let text = map.get("text")?.as_str()?;
    Some(sha256_hex(text.as_bytes()))
}

/// The one name in a report about an MCP server. A report that names none, or two, identifies no
/// server and is refused. Whether the name fits the tool is for the supervisor to judge.
fn server_identity(report: &Value) -> Checked<String> {
    let mut names = ["name", "server_name", "server", "id"]
        .into_iter()
        .filter_map(|field| report.get(field));
    let first = names.next().ok_or(Fault::Contract)?;
    let name = first.as_str().filter(|name| is_server_name(name));
    if names.any(|other| other != first) {
        return Err(Fault::Contract);
    }
    name.map(str::to_string).ok_or(Fault::Contract)
}

/// How the vendor describes the end of a call. Text, and any other shape, says no more than that
/// the call ended.
fn reported_outcome(response: &Value) -> HookOutcome {
    let says = |name: &str| response.get(name) == Some(&Value::Bool(true));
    if says("interrupted") {
        HookOutcome::Interrupted
    } else if says("isError") || says("is_error") {
        HookOutcome::Failed
    } else {
        HookOutcome::Completed
    }
}

// ---------------------------------------------------------------------------------------------
// Strict JSON
// ---------------------------------------------------------------------------------------------

/// Parse exactly one JSON object: UTF-8, bounded nesting, no repeated key at any level and nothing
/// after it. Two readers can disagree about a repeated key, so neither value is accepted.
pub(crate) fn parse_strict_object(
    input: &[u8],
) -> std::result::Result<Map<String, Value>, serde_json::Error> {
    let text = std::str::from_utf8(input).map_err(serde_json::Error::custom)?;
    let mut de = serde_json::Deserializer::from_str(text);
    let value = StrictValue { depth: 0 }.deserialize(&mut de)?;
    de.end()?;
    match value {
        Value::Object(object) => Ok(object),
        _ => Err(serde_json::Error::custom("not an object")),
    }
}

#[derive(Clone, Copy)]
struct StrictValue {
    depth: usize,
}

impl StrictValue {
    fn nested<E: serde::de::Error>(self) -> std::result::Result<Self, E> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(E::custom("nested too deeply"));
        }
        Ok(Self {
            depth: self.depth + 1,
        })
    }
}

impl<'de> DeserializeSeed<'de> for StrictValue {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, de: D) -> std::result::Result<Value, D::Error> {
        de.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictValue {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, v: bool) -> std::result::Result<Value, E> {
        Ok(v.into())
    }

    fn visit_i64<E>(self, v: i64) -> std::result::Result<Value, E> {
        Ok(v.into())
    }

    fn visit_u64<E>(self, v: u64) -> std::result::Result<Value, E> {
        Ok(v.into())
    }

    fn visit_f64<E>(self, v: f64) -> std::result::Result<Value, E> {
        Ok(v.into())
    }

    fn visit_str<E>(self, v: &str) -> std::result::Result<Value, E> {
        Ok(v.into())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Value, A::Error> {
        let inner = self.nested()?;
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(inner)? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<Value, A::Error> {
        let inner = self.nested()?;
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(A::Error::custom("repeated key"));
            }
            let value = map.next_value_seed(inner)?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

/// Names that appear in more than one group of a contract would shadow each other silently.
#[cfg(test)]
fn duplicate_field(vendor: HookVendor, event: HookEvent) -> Option<&'static str> {
    let mut seen = std::collections::BTreeSet::new();
    let fields = contract(vendor, event).expect("a registered event has a contract");
    fields
        .iter()
        .flat_map(|group| group.iter())
        .find(|f| !seen.insert(f.name))
        .map(|f| f.name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn claude_pre(tool: &str, input: Value) -> Value {
        json!({
            "session_id": "vendor-1", "transcript_path": "/fixture/t.jsonl", "cwd": "/fixture",
            "hook_event_name": "PreToolUse", "permission_mode": "default",
            "tool_name": tool, "tool_use_id": "toolu_1", "tool_input": input,
        })
    }

    fn parse(vendor: HookVendor, event: HookEvent, value: &Value) -> Checked<IpcOp> {
        parse_event(vendor, event, value.to_string().as_bytes(), "sess_1", "req")
    }

    #[test]
    fn contracts_name_each_field_once() {
        for vendor in [HookVendor::Claude, HookVendor::Codex] {
            for event in HookEvent::of(vendor) {
                assert_eq!(duplicate_field(vendor, *event), None);
            }
        }
    }

    #[test]
    fn only_identifiers_and_the_tool_name_are_sent() {
        let marker = "TL_FAKE_ONLY_ARGUMENT";
        let event = claude_pre("Read", json!({"file_path": format!("/fixture/{marker}")}));
        let op = parse(HookVendor::Claude, HookEvent::PreToolUse, &event).unwrap();
        let sent = serde_json::to_string(&op).unwrap();
        assert!(sent.contains("\"tool_name\":\"Read\""));
        for private in [marker, "/fixture", "transcript", "tool_input"] {
            assert!(!sent.contains(private), "{private}");
        }
    }

    #[test]
    fn strict_json_refuses_what_readers_disagree_about() {
        for good in [
            r#"{}"#,
            r#"{"a":{"b":1},"c":{"b":1}}"#,
            " {\"a\":[1.5,-2,null]} \n",
        ] {
            assert!(parse_strict_object(good.as_bytes()).is_ok(), "{good}");
        }
        for bad in [
            "",
            "[]",
            "null",
            r#"{"a":1,"a":1}"#,
            r#"{"a":1,"\u0061":2}"#,
            r#"{"x":[{"a":1,"a":2}]}"#,
            r#"{} {}"#,
            r#"{}x"#,
            r#"{"a":1,}"#,
            r#"{"a":NaN}"#,
            r#"{"a":1e999}"#,
            r#"{"a":"\ud800"}"#,
            "\u{feff}{}",
        ] {
            assert!(parse_strict_object(bad.as_bytes()).is_err(), "{bad}");
        }
        assert!(parse_strict_object(b"{\"a\":\"\xff\"}").is_err());
        let nested = |n: usize| format!("{{\"a\":{}{}}}", "[".repeat(n), "]".repeat(n));
        assert!(parse_strict_object(nested(MAX_JSON_DEPTH - 1).as_bytes()).is_ok());
        assert!(parse_strict_object(nested(MAX_JSON_DEPTH).as_bytes()).is_err());
    }

    #[test]
    fn missing_mistyped_and_unknown_fields_are_refused() {
        let base = claude_pre("Bash", json!({"command": "true"}));
        assert!(parse(HookVendor::Claude, HookEvent::PreToolUse, &base).is_ok());
        for name in [
            "session_id",
            "transcript_path",
            "cwd",
            "hook_event_name",
            "tool_name",
            "tool_use_id",
            "tool_input",
        ] {
            let mut event = base.clone();
            event.as_object_mut().unwrap().remove(name);
            let got = parse(HookVendor::Claude, HookEvent::PreToolUse, &event);
            assert_eq!(got.unwrap_err(), Fault::Contract, "{name}");
        }
        for (name, value) in [
            ("session_id", json!("")),
            ("session_id", json!("two words")),
            ("cwd", json!("relative")),
            ("hook_event_name", json!("pretooluse")),
            ("hook_event_name", json!("PostToolUse")),
            ("permission_mode", json!("unlimited")),
            ("tool_name", json!("Bash\n")),
            ("tool_name", json!(7)),
            ("tool_use_id", json!("x".repeat(257))),
            ("tool_input", json!("true")),
            ("tool_input", json!({"cmd": "true"})),
            ("surprise", json!(1)),
        ] {
            let mut event = base.clone();
            event[name] = value.clone();
            let got = parse(HookVendor::Claude, HookEvent::PreToolUse, &event);
            assert_eq!(got.unwrap_err(), Fault::Contract, "{name}={value}");
        }
    }

    #[test]
    fn codex_events_need_their_own_fields() {
        let base = json!({
            "session_id": "vendor-1", "transcript_path": null, "cwd": "/fixture",
            "hook_event_name": "PreToolUse", "model": "fixture", "permission_mode": "default",
            "turn_id": "turn-1", "tool_name": "Bash", "tool_use_id": "call_1",
            "tool_input": {"command": "true"}, "tool_target_is_remote": true, "review_only": true,
        });
        let op = parse(HookVendor::Codex, HookEvent::PreToolUse, &base).unwrap();
        let IpcOp::ObserveHookRead(call) = op else {
            panic!("expected a tool call");
        };
        assert_eq!(call.turn.as_deref(), Some("turn-1"));
        assert!(call.remote_target && call.review_only);
        for name in ["model", "permission_mode", "turn_id"] {
            let mut event = base.clone();
            event.as_object_mut().unwrap().remove(name);
            assert!(parse(HookVendor::Codex, HookEvent::PreToolUse, &event).is_err());
        }
        let mut auto = base.clone();
        auto["permission_mode"] = json!("auto");
        assert!(parse(HookVendor::Codex, HookEvent::PreToolUse, &auto).is_err());
        // `review_only` belongs to the event before a call, and a completion needs its result.
        let mut post = base.clone();
        post["hook_event_name"] = json!("PostToolUse");
        post["tool_response"] = json!("done");
        assert!(parse(HookVendor::Codex, HookEvent::PostToolUse, &post).is_err());
        post.as_object_mut().unwrap().remove("review_only");
        assert!(parse(HookVendor::Codex, HookEvent::PostToolUse, &post).is_ok());
        post.as_object_mut().unwrap().remove("tool_response");
        assert!(parse(HookVendor::Codex, HookEvent::PostToolUse, &post).is_err());
    }

    #[test]
    fn claude_start_accepts_only_the_fields_it_is_known_to_send() {
        let start = |source: &str, extra: Value| {
            let mut event = json!({
                "session_id": "vendor-1", "transcript_path": "/fixture/t", "cwd": "/fixture",
                "hook_event_name": "SessionStart", "source": source,
            });
            let fields = extra.as_object().unwrap().clone();
            event.as_object_mut().unwrap().extend(fields);
            parse(HookVendor::Claude, HookEvent::SessionStart, &event)
        };
        let resumed = json!({
            "seconds_since_last_response": 1, "context_tokens": 2,
            "prompt_cache_likely_expired": false, "estimated_cache_write_usd": 0.5,
        });
        assert!(start("startup", json!({})).is_ok());
        assert!(start("startup", json!({"session_title": "x", "model": "m"})).is_ok());
        assert!(start("resume", resumed.clone()).is_ok());
        assert!(start("elsewhere", json!({})).is_err());
        for (name, value) in resumed.as_object().unwrap() {
            assert!(start("startup", json!({name: value})).is_err(), "{name}");
            assert!(start("resume", json!({name: "text"})).is_err(), "{name}");
        }
        for source in ["startup", "resume"] {
            for value in [json!(3), json!(true), json!("x"), json!(null), json!({})] {
                let got = start(source, json!({"other_metric": value}));
                assert_eq!(got.unwrap_err(), Fault::Contract, "{source} {value}");
            }
        }
    }

    #[test]
    fn a_claude_failure_says_how_the_call_ended_and_never_why() {
        let marker = "TL_FAKE_ONLY_ERROR";
        let failure = |extra: Value| {
            let mut event = claude_pre("Bash", json!({"command": marker}));
            event["hook_event_name"] = json!("PostToolUseFailure");
            event["error"] = json!(format!("Exit code 1\n{marker}"));
            let fields = extra.as_object().unwrap().clone();
            event.as_object_mut().unwrap().extend(fields);
            event
        };
        let parsed =
            |event: &Value| parse(HookVendor::Claude, HookEvent::PostToolUseFailure, event);
        for (extra, outcome) in [
            (json!({}), HookOutcome::Failed),
            (json!({"is_interrupt": false}), HookOutcome::Failed),
            (json!({"duration_ms": 12}), HookOutcome::Failed),
            (json!({"is_interrupt": true}), HookOutcome::Interrupted),
        ] {
            let op = parsed(&failure(extra)).unwrap();
            let sent = serde_json::to_string(&op).unwrap();
            assert!(
                !sent.contains(marker) && !sent.contains("Exit code"),
                "{sent}"
            );
            let IpcOp::ObserveHookPostTool(call) = op else {
                panic!("expected the end of a call");
            };
            assert_eq!(call.outcome, Some(outcome));
        }

        let mut unexplained = failure(json!({}));
        unexplained.as_object_mut().unwrap().remove("error");
        assert_eq!(parsed(&unexplained).unwrap_err(), Fault::Contract);
        for extra in [
            json!({"error": null}),
            json!({"error": {"text": marker}}),
            json!({"is_interrupt": "true"}),
            json!({"is_interrupt": null}),
            json!({"duration_ms": "12"}),
            // The other event carries the result.
            json!({"tool_response": "done"}),
            json!({"hook_event_name": "PostToolUse"}),
            json!({"surprise": 1}),
        ] {
            let got = parsed(&failure(extra.clone()));
            assert_eq!(got.unwrap_err(), Fault::Contract, "{extra}");
        }
    }

    #[test]
    fn codex_has_no_failure_event() {
        assert!(!HookEvent::of(HookVendor::Codex).contains(&HookEvent::PostToolUseFailure));
        let event = json!({
            "session_id": "vendor-1", "transcript_path": null, "cwd": "/fixture",
            "hook_event_name": "PostToolUseFailure", "model": "fixture",
            "permission_mode": "default", "turn_id": "turn-1", "tool_name": "Bash",
            "tool_use_id": "call_1", "tool_input": {"command": "true"}, "error": "x",
        });
        let got = parse(HookVendor::Codex, HookEvent::PostToolUseFailure, &event);
        assert_eq!(got.unwrap_err(), Fault::Contract);
    }

    #[test]
    fn a_failed_or_interrupted_tool_is_not_reported_as_completed() {
        for (response, outcome) in [
            (json!("text"), HookOutcome::Completed),
            (json!([{"type": "text"}]), HookOutcome::Completed),
            (json!({"interrupted": false}), HookOutcome::Completed),
            (json!({"isError": false}), HookOutcome::Completed),
            (json!({"isError": true}), HookOutcome::Failed),
            (json!({"interrupted": true}), HookOutcome::Interrupted),
        ] {
            assert_eq!(reported_outcome(&response), outcome, "{response}");
        }
    }

    fn flagged_calls(vendor: HookVendor, tool: &str, flag: Option<Value>) -> [HookToolCall; 3] {
        let mut input = json!({"command": "TL_FAKE_ONLY_COMMAND"});
        let mut result = json!({"stdout": "TL_FAKE_ONLY_OUTPUT"});
        if let Some(flag) = &flag {
            input["dangerouslyDisableSandbox"] = flag.clone();
            result["dangerouslyDisableSandbox"] = flag.clone();
        }
        let plain = json!({"command": "TL_FAKE_ONLY_COMMAND"});
        let event = |name: &str, input: &Value, result: Option<&Value>| {
            let mut event = claude_pre(tool, input.clone());
            event["hook_event_name"] = json!(name);
            if vendor == HookVendor::Codex {
                event["model"] = json!("fixture");
                event["turn_id"] = json!("turn-1");
            }
            if let Some(result) = result {
                event["tool_response"] = result.clone();
            }
            event
        };
        [
            (HookEvent::PreToolUse, event("PreToolUse", &input, None)),
            (
                HookEvent::PostToolUse,
                event("PostToolUse", &input, Some(&json!("done"))),
            ),
            (
                HookEvent::PostToolUse,
                event("PostToolUse", &plain, Some(&result)),
            ),
        ]
        .map(|(kind, event)| {
            let op = parse(vendor, kind, &event).unwrap();
            let sent = serde_json::to_string(&op).unwrap();
            assert!(!sent.contains("TL_FAKE_ONLY"), "{sent}");
            assert!(!sent.contains("dangerously"), "{sent}");
            match op {
                IpcOp::ObserveHookRead(call) | IpcOp::ObserveHookPostTool(call) => {
                    assert_eq!(sent.contains("unsandboxed"), call.unsandboxed, "{sent}");
                    call
                }
                other => panic!("{other:?}"),
            }
        })
    }

    #[test]
    fn the_adapter_sends_one_boolean_and_no_command() {
        for flag in [json!(true), json!("true"), json!(1), json!(null), json!({})] {
            for call in flagged_calls(HookVendor::Claude, "Bash", Some(flag.clone())) {
                assert!(call.unsandboxed, "{flag}");
            }
        }
        for flag in [None, Some(json!(false))] {
            for call in flagged_calls(HookVendor::Claude, "Bash", flag.clone()) {
                assert!(!call.unsandboxed, "{flag:?}");
            }
        }
    }

    #[test]
    fn powershell_and_bash_are_treated_alike_and_codex_is_never_flagged() {
        let flag = Some(json!(true));
        for (vendor, tool, flagged) in [
            (HookVendor::Claude, "Bash", true),
            (HookVendor::Claude, "PowerShell", true),
            // The parameter belongs to a shell. Elsewhere it is somebody else's word.
            (HookVendor::Claude, "Agent", false),
            (HookVendor::Codex, "Bash", false),
            (HookVendor::Codex, "exec_command", false),
        ] {
            if tool == "Agent" {
                let input = json!({"prompt": "x", "dangerouslyDisableSandbox": true});
                let op = parse(vendor, HookEvent::PreToolUse, &claude_pre(tool, input)).unwrap();
                assert!(!serde_json::to_string(&op).unwrap().contains("unsandboxed"));
                continue;
            }
            for call in flagged_calls(vendor, tool, flag.clone()) {
                assert_eq!(call.unsandboxed, flagged, "{vendor:?} {tool}");
            }
        }
    }

    /// The request of an ordinary shell call, byte for byte as before the flag existed.
    #[test]
    fn a_request_without_the_flag_has_todays_bytes() {
        let [call, ..] = flagged_calls(HookVendor::Claude, "Bash", None);
        assert_eq!(
            serde_json::to_string(&call).unwrap(),
            r#"{"request_id":"req","vendor":"claude","session_id":"sess_1","vendor_session":"vendor-1","turn":null,"agent":null,"tool_use_id":"toolu_1","tool_name":"Bash","remote_target":false,"review_only":false,"outcome":null}"#
        );
    }
}
