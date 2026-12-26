//! `taintlock hook-adapter`: the process a vendor CLI runs for each hook event.
//!
//! It checks one JSON object on stdin, sends the supervisor only identifiers and the tool name,
//! and lets the call continue only after a matching acknowledgement. Success is exit 0 with empty
//! stdout, which leaves the vendor's own permission rules in force. A policy refusal is exit 0
//! with one fixed JSON object. Everything else is exit 2 with a fixed reason on stderr and empty
//! stdout. It never opens a file named in an event and never repeats any part of its input.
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
use serde::Deserializer;
use serde_json::{Map, Value};

use crate::hook_policy::{
    is_tool_name, is_wire_id, native_read_surface, HookAck, HookDecision, HookSessionStart,
    HookToolCall, HookVendor,
};
use crate::ipc::{
    IpcOp, IpcRequest, IpcResponse, IPC_SOCK_ENV, IPC_TOKEN_ENV, MAX_IPC_LINE_BYTES, SESSION_ID_ENV,
};

pub const SUBCOMMAND: &str = "hook-adapter";
/// Exit code that both vendors treat as a block when stderr holds a reason.
pub const EXIT_BLOCK: u8 = 2;
/// Covers reading stdin, connecting, sending and receiving.
pub const DEFAULT_TIMEOUT_MS: u64 = 2000;
/// Must stay below [`VENDOR_TIMEOUT_SECS`], or the vendor would stop the adapter first.
const MAX_TIMEOUT_MS: u64 = 4500;
/// Timeout written into generated vendor configuration.
pub const VENDOR_TIMEOUT_SECS: u64 = 5;

pub const MAX_PRE_BYTES: usize = 1024 * 1024;
pub const MAX_POST_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_JSON_DEPTH: usize = 64;

/// The only text ever written to stdout.
const DENY_OUTPUT: &str = r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"TaintLock policy denied this call"}}"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HookEvent {
    #[value(name = "SessionStart")]
    SessionStart,
    #[value(name = "PreToolUse")]
    PreToolUse,
    #[value(name = "PostToolUse")]
    PostToolUse,
}

impl HookEvent {
    pub const ALL: [Self; 3] = [Self::SessionStart, Self::PreToolUse, Self::PostToolUse];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::SessionStart => "SessionStart",
            Self::PreToolUse => "PreToolUse",
            Self::PostToolUse => "PostToolUse",
        }
    }

    fn max_bytes(self) -> usize {
        match self {
            Self::SessionStart | Self::PreToolUse => MAX_PRE_BYTES,
            Self::PostToolUse => MAX_POST_BYTES,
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

    /// Deadline in milliseconds for the whole exchange, below the 5 second vendor timeout.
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
        Err(_) => block(Fault::Arguments),
    })
}

fn block(fault: Fault) -> u8 {
    let _ = writeln!(io::stderr(), "{}", fault.reason());
    EXIT_BLOCK
}

/// Run one event under a watchdog. Reading stdin and the socket can block forever, so they happen
/// on a worker thread that is abandoned at the deadline; returning ends the process.
pub fn run(args: &HookAdapterArgs) -> u8 {
    let (vendor, event) = (args.vendor, args.event);
    let (tx, rx) = mpsc::channel();
    let worker = thread::Builder::new().spawn(move || {
        let _ = tx.send(exchange(vendor, event));
    });
    if worker.is_err() {
        return block(Fault::Internal);
    }
    let outcome = match rx.recv_timeout(Duration::from_millis(args.timeout_ms)) {
        Ok(outcome) => outcome,
        Err(mpsc::RecvTimeoutError::Timeout) => Err(Fault::Timeout),
        // The worker panicked.
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(Fault::Internal),
    };
    match outcome {
        Ok(HookDecision::Allow) => 0,
        Ok(HookDecision::Deny) => {
            let mut stdout = io::stdout().lock();
            match writeln!(stdout, "{DENY_OUTPUT}").and_then(|()| stdout.flush()) {
                Ok(()) => 0,
                Err(_) => block(Fault::Output),
            }
        }
        Err(fault) => block(fault),
    }
}

fn exchange(vendor: HookVendor, event: HookEvent) -> Checked<HookDecision> {
    let input = read_bounded(io::stdin().lock(), event.max_bytes())?;
    let session = SessionEnv::load()?;
    let op = parse_event(vendor, event, &input, &session.id)?;
    let ack = session.send(&op)?;
    verify_ack(&op, &ack, &session.id)?;
    Ok(ack.decision)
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

/// Accept exactly one newline-terminated answer.
fn parse_reply(reply: &[u8]) -> Checked<HookAck> {
    let line = reply.strip_suffix(b"\n").ok_or(Fault::Ack)?;
    let value = parse_strict_object(line).map_err(|_| Fault::Ack)?;
    let reply: IpcResponse =
        serde_json::from_value(Value::Object(value)).map_err(|_| Fault::Ack)?;
    match (reply.status, reply.hook) {
        (200, Some(ack)) => Ok(ack),
        (200, None) => Err(Fault::Ack),
        _ => Err(Fault::Refused),
    }
}

fn verify_ack(op: &IpcOp, ack: &HookAck, session_id: &str) -> Checked<()> {
    let linked = ack.event_ref.strip_prefix("hook_").is_some_and(|hex| {
        hex.len() == 16
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    let consistent = match op {
        // A built-in read-capable tool is always marked, so any other answer is not about it.
        IpcOp::ObserveHookRead(call) => {
            native_read_surface(call.vendor, &call.tool_name).is_none()
                || (ack.untrusted_read && ack.taint_state_seq > 0)
        }
        // Only a call that is about to run can be denied.
        _ => ack.decision == HookDecision::Allow,
    };
    if ack.session_id == session_id && linked && consistent {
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

fn contract(vendor: HookVendor, event: HookEvent) -> [&'static [Field]; 3] {
    use HookEvent::{PostToolUse, PreToolUse, SessionStart};
    match (vendor, event) {
        (HookVendor::Claude, SessionStart) => [CLAUDE_COMMON, CLAUDE_START, &[]],
        (HookVendor::Claude, PreToolUse) => [CLAUDE_COMMON, CLAUDE_TOOL, &[]],
        (HookVendor::Claude, PostToolUse) => [CLAUDE_COMMON, CLAUDE_TOOL, CLAUDE_POST],
        (HookVendor::Codex, SessionStart) => [CODEX_COMMON, CODEX_START, &[]],
        (HookVendor::Codex, PreToolUse) => [CODEX_COMMON, CODEX_TOOL, CODEX_PRE],
        (HookVendor::Codex, PostToolUse) => [CODEX_COMMON, CODEX_TOOL, CODEX_POST],
    }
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
) -> Checked<IpcOp> {
    let object = parse_strict_object(input).map_err(|_| Fault::Json)?;
    let fields = contract(vendor, event);
    let known = || fields.iter().flat_map(|group| group.iter());
    if known().any(|f| f.required && !object.contains_key(f.name)) {
        return Err(Fault::Contract);
    }
    for (name, value) in &object {
        let accepted = match known().find(|f| f.name == name) {
            Some(field) => matches_kind(field.kind, value),
            // Resumed Claude sessions add metrics whose names are not documented. They are plain
            // values, ignored here and never forwarded. Nothing else may be unknown.
            None => {
                (vendor, event) == (HookVendor::Claude, HookEvent::SessionStart)
                    && !value.is_object()
                    && !value.is_array()
            }
        };
        if !accepted {
            return Err(Fault::Contract);
        }
    }
    let text = |name: &str| object.get(name).and_then(Value::as_str);
    let owned = |name: &str| text(name).map(str::to_string);
    let flag = |name: &str| object.get(name).and_then(Value::as_bool).unwrap_or(false);
    let needed = |name: &str| owned(name).ok_or(Fault::Contract);
    if text("hook_event_name") != Some(event.as_str()) {
        return Err(Fault::Contract);
    }

    if event == HookEvent::SessionStart {
        let source = object.get("source").cloned().unwrap_or_default();
        return Ok(IpcOp::ObserveHookSessionStart(HookSessionStart {
            vendor,
            session_id: session_id.to_string(),
            vendor_session: needed("session_id")?,
            source: serde_json::from_value(source).map_err(|_| Fault::Contract)?,
        }));
    }

    let tool_name = needed("tool_name")?;
    let argument = |name: &str| object["tool_input"].get(name).and_then(Value::as_str);
    let (texts, paths) = tool_arguments(vendor, &tool_name);
    if !texts.iter().all(|name| argument(name).is_some())
        || !paths
            .iter()
            .all(|name| argument(name).is_some_and(is_absolute))
    {
        return Err(Fault::Contract);
    }
    let call = HookToolCall {
        vendor,
        session_id: session_id.to_string(),
        vendor_session: needed("session_id")?,
        turn: owned("turn_id"),
        agent: owned("agent_id"),
        tool_use_id: needed("tool_use_id")?,
        tool_name,
        remote_target: flag("tool_target_is_remote"),
        review_only: flag("review_only"),
    };
    Ok(match event {
        HookEvent::PostToolUse => IpcOp::ObserveHookPostTool(call),
        _ => IpcOp::ObserveHookRead(call),
    })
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
    contract(vendor, event)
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
        parse_event(vendor, event, value.to_string().as_bytes(), "sess_1")
    }

    #[test]
    fn contracts_name_each_field_once() {
        for vendor in [HookVendor::Claude, HookVendor::Codex] {
            for event in HookEvent::ALL {
                assert_eq!(duplicate_field(vendor, event), None);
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
    fn claude_start_ignores_plain_metrics_but_not_structures() {
        let mut event = json!({
            "session_id": "vendor-1", "transcript_path": "/fixture/t", "cwd": "/fixture",
            "hook_event_name": "SessionStart", "source": "resume", "resume_metric": 3,
        });
        assert!(parse(HookVendor::Claude, HookEvent::SessionStart, &event).is_ok());
        event["resume_metric"] = json!({"nested": true});
        assert!(parse(HookVendor::Claude, HookEvent::SessionStart, &event).is_err());
        event.as_object_mut().unwrap().remove("resume_metric");
        event["source"] = json!("elsewhere");
        assert!(parse(HookVendor::Claude, HookEvent::SessionStart, &event).is_err());
    }
}
