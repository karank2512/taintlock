mod wire;

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::OpenOptions;
use std::future::Future;
use std::io::{BufRead, BufReader as StdBufReader, Write};
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::io::{AsyncBufRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};

use crate::audit::{free_texts, AuditDecision, AuditEvent, AuditLogger, AuditSurface, OwaspTag};
use crate::config::{Config, McpServerConfig, TaintSinkClass};
use crate::error::{Result, TaintLockError};
use crate::ipc::{IpcClient, IpcResponse};
use crate::lockfile::{
    canonical_json_string, canonicalize_json_value, hash_mcp_tools, Lockfile, McpToolDefinition,
};
use crate::mcp_preview::mcp_payload_sha256;
use crate::provenance::{
    classify_resource_read, classify_tool_read, new_ref, Classification, McpRead, SOURCE_READ_EVENT,
};
use crate::scrubber::{redact_spans, ScrubRuleSet};
use crate::taint::{SinkAction, SinkKind};
use wire::{id_key, BoundedLines, Line, ParseError, ServerMessage, ShapeError};

pub const MCP_SECURITY_ERROR_RUG_PULL: i64 = -32001;
pub const MCP_SECURITY_ERROR_TAINT_DENIED: i64 = -32002;
pub const MCP_SECURITY_ERROR_PIN_DENIED: i64 = -32003;
pub const MCP_SECURITY_ERROR_RESPONSE_WITHHELD: i64 = -32004;

const INTERNAL_VERIFY_ID_PREFIX: &str = "__taintlock_verify_";
const MAX_JSONRPC_LINE_BYTES: usize = 8 * 1024 * 1024;
const MAX_QUEUED_CLIENT_LINES: usize = 1024;
const MAX_QUEUED_CLIENT_BYTES: usize = 16 * 1024 * 1024;
const CHILD_REAP_TIMEOUT: Duration = Duration::from_millis(500);
const CLIENT_EOF_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Approval gate consulted when an MCP server is encountered for the first time
/// and does not yet have a pinned SHA-256 entry in `taintlock.lock`.
pub trait PinApprovalGate: Send + Sync {
    fn approve_first_run_pin(
        &self,
        server_name: &str,
        tools: &[McpToolDefinition],
        digest: &str,
    ) -> bool;
}

/// Fail-closed gate rejecting unpinned MCP servers when running non-interactively.
#[derive(Debug, Default, Clone, Copy)]
pub struct DenyUnpinnedGate;

impl PinApprovalGate for DenyUnpinnedGate {
    fn approve_first_run_pin(
        &self,
        _server_name: &str,
        _tools: &[McpToolDefinition],
        _digest: &str,
    ) -> bool {
        false
    }
}

/// Explicitly opted-in first-run pin gate (used with `--pin-first-run` or fixture tests).
#[derive(Debug, Default, Clone, Copy)]
pub struct AutoPinFirstRunGate;

impl PinApprovalGate for AutoPinFirstRunGate {
    fn approve_first_run_pin(
        &self,
        _server_name: &str,
        _tools: &[McpToolDefinition],
        _digest: &str,
    ) -> bool {
        true
    }
}

/// Interactive `/dev/tty` pin confirmation gate for first-run MCP servers.
#[derive(Debug, Default, Clone, Copy)]
pub struct TtyPinGate;

impl PinApprovalGate for TtyPinGate {
    fn approve_first_run_pin(
        &self,
        server_name: &str,
        tools: &[McpToolDefinition],
        digest: &str,
    ) -> bool {
        let Ok(tty_read) = OpenOptions::new().read(true).open("/dev/tty") else {
            return false;
        };
        let Ok(mut tty_write) = OpenOptions::new().write(true).open("/dev/tty") else {
            return false;
        };
        let mut reader = StdBufReader::new(tty_read);
        prompt_pin_on_streams(&mut reader, &mut tty_write, server_name, tools, digest)
    }
}

/// Render an out-of-band first-run pin confirmation prompt and parse `[p]in` / `[d]eny`.
/// Fails closed (`false`) on EOF, I/O error, or unrecognized input.
pub fn prompt_pin_on_streams<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    server_name: &str,
    tools: &[McpToolDefinition],
    digest: &str,
) -> bool {
    let mut tool_names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
    tool_names.sort_unstable();
    let prompt = format!(
        "\n[TAINTLOCK MCP FIRST-RUN PIN]\n\
         server:        {}\n\
         tool_count:    {}\n\
         tools:         {}\n\
         tools_sha256:  {}\n\
         pin this schema to taintlock.lock? ([p]in / [d]eny): ",
        server_name,
        tools.len(),
        tool_names.join(", "),
        digest
    );
    if writer.write_all(prompt.as_bytes()).is_err() || writer.flush().is_err() {
        return false;
    }
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) | Err(_) => false,
        Ok(_) => matches!(line.trim().to_ascii_lowercase().as_str(), "p" | "pin"),
    }
}

/// Runtime options for running `McpProxy`.
pub struct McpProxyOptions {
    pub server_name: String,
    pub lock_path: PathBuf,
    pub command_override: Option<Vec<String>>,
    pub session_id: String,
    pub ipc_client: Option<IpcClient>,
    pub audit: Option<Arc<Mutex<AuditLogger>>>,
    pub pin_gate: Arc<dyn PinApprovalGate>,
    pub scrubber: Option<Arc<ScrubRuleSet>>,
    /// Explicit opt-out allowing `external_write` and `exec` tools when no supervisor IPC is
    /// attached. Provides no taint tracking or write protection.
    pub allow_unsupervised_no_protection: bool,
}

/// Who looks for secrets in what the server sends.
enum ScrubPlan {
    /// There are no secrets to look for.
    Off,
    Local(Arc<ScrubRuleSet>),
    /// The supervisor, which keeps the secrets out of this confined process.
    Supervisor {
        client: IpcClient,
        overlap: usize,
    },
    Both {
        rules: Arc<ScrubRuleSet>,
        client: IpcClient,
        overlap: usize,
    },
}

impl ScrubPlan {
    /// Ask once, at the start. A supervisor that cannot say whether it has secrets ends the session.
    async fn resolve(options: &McpProxyOptions) -> Result<Self> {
        let rules = options.scrubber.clone().filter(|rules| !rules.is_empty());
        let supervised = match &options.ipc_client {
            Some(client) => Some((client.clone(), client.scrub_info().await?)),
            None => None,
        };
        Ok(
            match (rules, supervised.filter(|(_, overlap)| *overlap > 0)) {
                (None, None) => Self::Off,
                (Some(rules), None) => Self::Local(rules),
                (None, Some((client, overlap))) => Self::Supervisor { client, overlap },
                (Some(rules), Some((client, overlap))) => Self::Both {
                    rules,
                    client,
                    overlap,
                },
            },
        )
    }

    /// `text` without its secrets, and their names.
    async fn clean(&self, text: &str) -> Result<(String, Vec<String>)> {
        let (rules, asked) = match self {
            Self::Off => return Ok((text.to_string(), Vec::new())),
            Self::Local(rules) => (Some(rules), None),
            Self::Supervisor { client, overlap } => (None, Some((client, *overlap))),
            Self::Both {
                rules,
                client,
                overlap,
            } => (Some(rules), Some((client, *overlap))),
        };
        let mut spans = rules.map_or_else(Vec::new, |rules| rules.find_spans(text.as_bytes()));
        if let Some((client, overlap)) = asked {
            spans.extend(client.scrub_text(text, overlap).await?);
        }
        redact_spans(text, spans)
            .ok_or_else(|| TaintLockError::Ipc("the scrub answer does not fit the text".into()))
    }

    /// `clean` for a text that is shown or recorded in any case. Without an answer about it, all of
    /// it is left out.
    async fn clean_or_withhold(&self, text: &str) -> String {
        match self.clean(text).await {
            Ok((text, _)) => text,
            Err(_) => "[WITHHELD]".to_string(),
        }
    }
}

/// The options of a running proxy and its way of scrubbing.
struct Session {
    options: McpProxyOptions,
    scrub: ScrubPlan,
}

impl std::ops::Deref for Session {
    type Target = McpProxyOptions;

    fn deref(&self) -> &McpProxyOptions {
        &self.options
    }
}

#[derive(Debug, Clone)]
enum PendingCall {
    ToolsList { raw_id: Value },
    ToolsCall { tool_name: String },
    ResourcesRead { uri: Value },
    Other,
}

struct PendingApproval {
    raw_id: Option<Value>,
    tool_name: String,
    sink_kind: SinkKind,
    action_sha256: String,
    outbound_line: String,
    check: Pin<Box<dyn Future<Output = Result<IpcResponse>> + Send>>,
}

enum ClientMessageOutcome {
    Done,
    PendingApproval(PendingApproval),
}

/// JSON-RPC stdio proxy with canonical `tools/list` pinning. On detected rug pulls,
/// attempt process-group termination. Shared taint tracking uses supervisor IPC
/// when configured.
pub struct McpProxy;

impl McpProxy {
    /// Run the MCP proxy bridging real process stdin/stdout to the child MCP server.
    pub async fn run_stdio(config: &Config, options: McpProxyOptions) -> Result<()> {
        let stdin = BufReader::new(tokio::io::stdin());
        let stdout = tokio::io::stdout();
        Self::run_with_streams(config, options, stdin, stdout).await
    }

    /// Run the MCP proxy over arbitrary async client streams (used by both CLI stdio and tests).
    pub async fn run_with_streams<R, W>(
        config: &Config,
        options: McpProxyOptions,
        client_in: R,
        mut client_out: W,
    ) -> Result<()>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let server_cfg = config
            .mcp_servers
            .iter()
            .find(|s| s.name == options.server_name)
            .ok_or_else(|| {
                TaintLockError::Mcp(format!(
                    "MCP server '{}' is not declared in taintlock.yaml; failing closed",
                    options.server_name
                ))
            })?
            .clone();

        if !server_cfg.require_lock {
            return Err(TaintLockError::Mcp(format!(
                "MCP server '{}' has require_lock=false; failing closed",
                options.server_name
            )));
        }

        let policy_sha256 = config.decision_policy_sha256()?;

        let cmd_vec = match &options.command_override {
            Some(v) if !v.is_empty() => v.clone(),
            _ => server_cfg.command.clone(),
        };
        if cmd_vec.is_empty() {
            return Err(TaintLockError::Mcp(format!(
                "MCP server '{}' has empty command",
                options.server_name
            )));
        }

        let mut lockfile = if options.lock_path.exists() {
            Lockfile::from_file(&options.lock_path)?
        } else {
            Lockfile::new()
        };

        let options = Session {
            scrub: ScrubPlan::resolve(&options).await?,
            options,
        };
        if options.ipc_client.is_none() && options.allow_unsupervised_no_protection {
            eprintln!(
                "taintlock warning: mcp-proxy for '{}' started with --allow-unsupervised-no-protection without a supervisor; external_write and exec tools are NOT gated or protected. Start your client under `taintlock run` for protection.",
                options.server_name
            );
            record_audit(
                &options,
                "mcp_unsupervised_no_protection",
                OwaspTag::None,
                AuditDecision::Info,
                json!({
                    "server": options.server_name,
                    "flag": "--allow-unsupervised-no-protection",
                    "warning": "running without a supervisor; external_write and exec tools are not gated or protected"
                }),
            ).await?;
        }

        let mut child = spawn_mcp_child(&cmd_vec)?;
        let child_pid = child.id();
        let mut child_stdin = Some(
            child
                .stdin
                .take()
                .ok_or_else(|| TaintLockError::Mcp("failed to capture child stdin".to_string()))?,
        );
        let child_stdout = child
            .stdout
            .take()
            .ok_or_else(|| TaintLockError::Mcp("failed to capture child stdout".to_string()))?;
        let child_out_reader = BufReader::new(child_stdout);

        let mut pending: HashMap<String, PendingCall> = HashMap::new();
        let mut pending_probes: HashSet<String> = HashSet::new();
        let mut probe_counter: u64 = 0;

        // A client gets an answer to an oversized line, so that line is read to its end. An
        // oversized line from the server ends the session at once.
        let mut client_lines = BoundedLines::new(client_in, MAX_JSONRPC_LINE_BYTES, true);
        let mut child_lines = BoundedLines::new(child_out_reader, MAX_JSONRPC_LINE_BYTES, false);
        let mut queued_client_lines: VecDeque<String> = VecDeque::new();
        let mut queued_client_bytes: usize = 0;
        let mut pending_approval: Option<PendingApproval> = None;
        let mut client_eof = false;
        let mut eof_deadline: Option<tokio::time::Instant> = None;

        loop {
            while pending_approval.is_none() && !client_eof {
                let Some(next_line) = queued_client_lines.pop_front() else {
                    break;
                };
                queued_client_bytes = queued_client_bytes.saturating_sub(next_line.len());
                if let Some(stdin) = child_stdin.as_mut() {
                    match handle_client_message(
                        &next_line,
                        &server_cfg,
                        &options,
                        &mut pending,
                        stdin,
                        &mut client_out,
                    )
                    .await
                    {
                        Ok(ClientMessageOutcome::Done) => {}
                        Ok(ClientMessageOutcome::PendingApproval(approval)) => {
                            if let Some(cancel_idx) =
                                find_matching_cancel(&queued_client_lines, approval.raw_id.as_ref())
                            {
                                if let Some(removed) = queued_client_lines.remove(cancel_idx) {
                                    queued_client_bytes =
                                        queued_client_bytes.saturating_sub(removed.len());
                                }
                                // Cancelled by a pipelined notifications/cancelled before opening
                                // the supervisor IPC connection; never forward the call.
                                drop(approval);
                            } else {
                                pending_approval = Some(approval);
                            }
                        }
                        Err(err) => {
                            let _ = kill_child_process_group(&mut child, child_pid).await;
                            return Err(err);
                        }
                    }
                }
            }

            tokio::select! {
                biased;

                res = client_lines.next_line(), if !client_eof => {
                    match res {
                        Ok(Line::Eof) => {
                            client_eof = true;
                            // Drop any pending approval synchronously so its supervisor IPC UDS
                            // stream closes immediately; a late terminal approval will then fail
                            // the supervisor's caller check and never allow or clear taint.
                            pending_approval = None;
                            queued_client_lines.clear();
                            queued_client_bytes = 0;
                            // Drop ChildStdin to close the OS pipe write FD and deliver EOF to child.
                            drop(child_stdin.take());
                            eof_deadline = Some(tokio::time::Instant::now() + CLIENT_EOF_DRAIN_TIMEOUT);
                            continue;
                        }
                        Ok(Line::TooLong) => {
                            write_jsonrpc_error(
                                &mut client_out,
                                Value::Null,
                                -32600,
                                "taintlock: JSON-RPC message exceeded size limit",
                                None,
                            ).await?;
                            continue;
                        }
                        Ok(Line::Text(line)) => {
                            let trimmed = line.trim();
                            if trimmed.is_empty() {
                                continue;
                            }
                            if let Some(active) = &pending_approval {
                                if is_matching_cancel(trimmed, active.raw_id.as_ref()) {
                                    // Drop the pending approval immediately, closing its supervisor
                                    // IPC stream so a late answer on the terminal cannot approve or
                                    // clear taint, and never forward the cancelled call.
                                    pending_approval = None;
                                    continue;
                                }
                                if queued_client_lines.len() >= MAX_QUEUED_CLIENT_LINES
                                    || queued_client_bytes.saturating_add(trimmed.len())
                                        > MAX_QUEUED_CLIENT_BYTES
                                {
                                    drop(pending_approval.take());
                                    let _ = kill_child_process_group(&mut child, child_pid).await;
                                    return Err(TaintLockError::Mcp(
                                        "too many pipelined MCP client messages while approval prompt is open"
                                            .to_string(),
                                    ));
                                }
                            }
                            queued_client_bytes += trimmed.len();
                            queued_client_lines.push_back(trimmed.to_string());
                        }
                        Ok(Line::NotUtf8) => {
                            drop(pending_approval.take());
                            let _ = kill_child_process_group(&mut child, child_pid).await;
                            return Err(TaintLockError::io_no_path(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "stream did not contain valid UTF-8",
                            )));
                        }
                        Err(err) => {
                            drop(pending_approval.take());
                            let _ = kill_child_process_group(&mut child, child_pid).await;
                            return Err(TaintLockError::io_no_path(err));
                        }
                    }
                }

                res = child_lines.next_line() => {
                    let outcome = match res {
                        Ok(Line::Eof) => break,
                        Ok(Line::TooLong) => {
                            drop(pending_approval.take());
                            let kill_ms = kill_child_process_group(&mut child, child_pid).await;
                            record_audit(
                                &options,
                                "mcp_oversized_response_killed",
                                OwaspTag::Asi04,
                                AuditDecision::Kill,
                                json!({"server": options.server_name, "kill_ms": kill_ms}),
                            ).await?;
                            return Err(TaintLockError::Mcp(
                                "MCP child response exceeded 8 MiB limit; child terminated".to_string(),
                            ));
                        }
                        Ok(Line::NotUtf8) => Err(ChildViolation::Malformed {
                            reason: "invalid_utf8",
                            message: "child MCP server emitted a line that is not UTF-8".to_string(),
                        }),
                        Ok(Line::Text(child_line)) => {
                            let trimmed = child_line.trim();
                            if trimmed.is_empty() {
                                continue;
                            }
                            handle_child_message(
                                trimmed,
                                &server_cfg,
                                &policy_sha256,
                                &options,
                                &mut lockfile,
                                &mut pending,
                                &mut pending_probes,
                                &mut probe_counter,
                                &mut child_stdin,
                                &mut client_out,
                            ).await
                        }
                        Err(err) => Err(ChildViolation::Fatal(TaintLockError::io_no_path(err))),
                    };

                    match outcome {
                        Ok(()) => {}
                        Err(ChildViolation::RugPull { raw_id, trigger, expected, actual, message }) => {
                            drop(pending_approval.take());
                            let kill_ms = kill_child_process_group(&mut child, child_pid).await;
                            let actual = options.scrub.clean_or_withhold(&actual).await;
                            let message = options.scrub.clean_or_withhold(&message).await;
                            record_audit(
                                &options,
                                "mcp_rug_pull_killed",
                                OwaspTag::Asi04,
                                AuditDecision::Kill,
                                json!({
                                    "server": options.server_name,
                                    "trigger": trigger,
                                    "expected_sha256": expected,
                                    "actual_sha256": actual,
                                    "kill_ms": kill_ms
                                }),
                            ).await?;
                            let err_data = json!({
                                "owasp": "ASI04",
                                "server": options.server_name,
                                "trigger": trigger,
                                "expected": expected,
                                "actual": actual,
                                "kill_ms": kill_ms
                            });
                            let frame = if let Some(id) = raw_id {
                                jsonrpc_error(id, MCP_SECURITY_ERROR_RUG_PULL, &message, Some(err_data))
                            } else {
                                json!({
                                    "jsonrpc": "2.0",
                                    "method": "notifications/taintlock/security_error",
                                    "params": {
                                        "code": MCP_SECURITY_ERROR_RUG_PULL,
                                        "message": message,
                                        "data": err_data
                                    }
                                })
                            };
                            let _ =
                                scrub_outbound(&frame.to_string(), "tools/list", &options, &mut client_out)
                                    .await;
                            return Err(TaintLockError::LockfileMismatch {
                                server: options.server_name.clone(),
                                expected,
                                actual,
                            });
                        }
                        Err(ChildViolation::PinDenied { raw_id, reason }) => {
                            drop(pending_approval.take());
                            let kill_ms = kill_child_process_group(&mut child, child_pid).await;
                            let reason = options.scrub.clean_or_withhold(&reason).await;
                            record_audit(
                                &options,
                                "mcp_schema_pin_denied",
                                OwaspTag::Asi04,
                                AuditDecision::Deny,
                                json!({
                                    "server": options.server_name,
                                    "reason": reason,
                                    "kill_ms": kill_ms
                                }),
                            ).await?;
                            let frame =
                                jsonrpc_error(raw_id, MCP_SECURITY_ERROR_PIN_DENIED, &reason, None);
                            let _ =
                                scrub_outbound(&frame.to_string(), "tools/list", &options, &mut client_out)
                                    .await;
                            return Err(TaintLockError::Mcp(reason));
                        }
                        Err(ChildViolation::Malformed { reason, message }) => {
                            drop(pending_approval.take());
                            let kill_ms = kill_child_process_group(&mut child, child_pid).await;
                            record_audit(
                                &options,
                                "mcp_malformed_message_killed",
                                OwaspTag::Asi04,
                                AuditDecision::Kill,
                                json!({
                                    "server": options.server_name,
                                    "reason": reason,
                                    "kill_ms": kill_ms
                                }),
                            ).await?;
                            return Err(TaintLockError::Mcp(
                                options.scrub.clean_or_withhold(&message).await,
                            ));
                        }
                        Err(ChildViolation::Fatal(err)) => {
                            drop(pending_approval.take());
                            let _ = kill_child_process_group(&mut child, child_pid).await;
                            return Err(err);
                        }
                    }
                }

                check_res = async {
                    pending_approval
                        .as_mut()
                        .expect("guarded by pending_approval.is_some()")
                        .check
                        .as_mut()
                        .await
                }, if pending_approval.is_some() => {
                    let approval = pending_approval
                        .take()
                        .expect("guarded by pending_approval.is_some()");
                    if let Some(stdin) = child_stdin.as_mut() {
                        if let Err(err) = finish_pending_approval(
                            approval,
                            check_res,
                            &options,
                            &mut pending,
                            stdin,
                            &mut client_out,
                        )
                        .await
                        {
                            let _ = kill_child_process_group(&mut child, child_pid).await;
                            return Err(err);
                        }
                    }
                }

                _ = async {
                    if let Some(deadline) = eof_deadline {
                        tokio::time::sleep_until(deadline).await;
                    }
                }, if eof_deadline.is_some() => {
                    drop(pending_approval.take());
                    let _ = kill_child_process_group(&mut child, child_pid).await;
                    break;
                }
            }
        }

        // Wait briefly for the child and attempt termination on timeout.
        let wait_res = tokio::time::timeout(CHILD_REAP_TIMEOUT, child.wait()).await;
        if wait_res.is_err() {
            let _ = kill_child_process_group(&mut child, child_pid).await;
        }
        Ok(())
    }
}

enum ChildViolation {
    RugPull {
        raw_id: Option<Value>,
        trigger: String,
        expected: String,
        actual: String,
        message: String,
    },
    PinDenied {
        raw_id: Value,
        reason: String,
    },
    /// The server wrote something that is not one well-formed message. `reason` is recorded, so
    /// it is a fixed text and never comes from the server.
    Malformed {
        reason: &'static str,
        message: String,
    },
    Fatal(TaintLockError),
}

impl From<TaintLockError> for ChildViolation {
    fn from(err: TaintLockError) -> Self {
        Self::Fatal(err)
    }
}

async fn handle_client_message<W1, W2>(
    raw_line: &str,
    server_cfg: &McpServerConfig,
    options: &Session,
    pending: &mut HashMap<String, PendingCall>,
    child_stdin: &mut W1,
    client_out: &mut W2,
) -> Result<ClientMessageOutcome>
where
    W1: AsyncWrite + Unpin,
    W2: AsyncWrite + Unpin,
{
    // A repeated member counts with its last value. The server might read another one, so it gets
    // the message as it was read here instead of the raw line.
    let (parsed, has_repeat) = match wire::parse_strict(raw_line) {
        Err(ParseError::RepeatedMember) => (serde_json::from_str(raw_line).ok(), true),
        other => (other.ok(), false),
    };
    let msg: Value = match parsed {
        Some(v @ Value::Object(_)) => v,
        _ => {
            write_jsonrpc_error(
                client_out,
                Value::Null,
                -32700,
                "taintlock: invalid JSON-RPC object",
                None,
            )
            .await?;
            return Ok(ClientMessageOutcome::Done);
        }
    };
    let as_read = if has_repeat {
        Some(canonical_json_string(&msg)?)
    } else {
        None
    };
    let client_line = as_read.as_deref().unwrap_or(raw_line);

    let method = msg.get("method").and_then(Value::as_str);
    // Only requests expect a response. A client's reply to a server request also has an id and
    // must not be mistaken for one.
    let raw_id = msg.get("id").filter(|_| method.is_some()).cloned();

    // Reusing an id that is still in flight would make responses attributable to the wrong read.
    if let Some(id) = &raw_id {
        if pending.contains_key(&id_key(id)) {
            write_jsonrpc_error(
                client_out,
                id.clone(),
                -32600,
                "taintlock: request id is already in flight",
                None,
            )
            .await?;
            return Ok(ClientMessageOutcome::Done);
        }
    }

    match method {
        Some("tools/list") => {
            if let Some(id) = raw_id {
                let key = id_key(&id);
                pending.insert(key, PendingCall::ToolsList { raw_id: id });
            }
            write_raw_line(child_stdin, client_line).await?;
        }
        Some("tools/call") => {
            let tool_name = msg
                .get("params")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if tool_name.is_empty() {
                if let Some(id) = raw_id {
                    write_jsonrpc_error(
                        client_out,
                        id,
                        -32602,
                        "taintlock: tools/call missing params.name",
                        None,
                    )
                    .await?;
                }
                return Ok(ClientMessageOutcome::Done);
            }

            let sink_class = server_cfg
                .tools
                .get(&tool_name)
                .map_or(server_cfg.default_sink, |policy| policy.sink);

            let mut line_to_forward: Option<String> = None;
            if matches!(
                sink_class,
                TaintSinkClass::ExternalWrite | TaintSinkClass::Exec
            ) {
                let params_obj = msg.get("params").and_then(Value::as_object);
                let mut forwarded_params = serde_json::Map::new();
                forwarded_params.insert("name".to_string(), Value::String(tool_name.clone()));
                let mut extra_params = serde_json::Map::new();
                let mut has_arguments_key = false;
                let mut args_val = Value::Null;
                if let Some(obj) = params_obj {
                    for (k, v) in obj {
                        if k == "name" {
                            continue;
                        } else if k == "arguments" {
                            has_arguments_key = true;
                            args_val = canonicalize_json_value(v);
                        } else {
                            let canonical_v = canonicalize_json_value(v);
                            extra_params.insert(k.clone(), canonical_v.clone());
                            forwarded_params.insert(k.clone(), canonical_v);
                        }
                    }
                }
                if has_arguments_key {
                    forwarded_params.insert("arguments".to_string(), args_val.clone());
                }

                let mut forwarded_msg = serde_json::Map::new();
                forwarded_msg.insert("jsonrpc".to_string(), Value::String("2.0".to_string()));
                if let Some(id) = &raw_id {
                    forwarded_msg.insert("id".to_string(), canonicalize_json_value(id));
                }
                forwarded_msg.insert(
                    "method".to_string(),
                    Value::String("tools/call".to_string()),
                );
                forwarded_msg.insert("params".to_string(), Value::Object(forwarded_params));

                let outbound_line = canonical_json_string(&Value::Object(forwarded_msg))?;
                let args_canonical = canonical_json_string(&args_val)?;
                let extra_canonical = if extra_params.is_empty() {
                    None
                } else {
                    Some(canonical_json_string(&Value::Object(extra_params))?)
                };
                let payload_digest =
                    mcp_payload_sha256(&args_canonical, extra_canonical.as_deref());

                let sink_kind = match sink_class {
                    TaintSinkClass::ExternalWrite => SinkKind::McpExternalWrite,
                    TaintSinkClass::Exec => SinkKind::McpExec,
                    _ => unreachable!(),
                };
                let action = SinkAction {
                    surface: AuditSurface::Mcp,
                    kind: sink_kind,
                    target: options.server_name.clone(),
                    method: tool_name.clone(),
                    path: format!("mcp://{}/{}", options.server_name, tool_name),
                    summary: format!("MCP {} tool '{}'", options.server_name, tool_name),
                    payload_sha256: Some(payload_digest),
                };

                if let Some(ipc) = &options.ipc_client {
                    let action_sha256 = action.action_sha256();
                    let ipc = ipc.clone();
                    let check = Box::pin(async move {
                        ipc.check_mcp_sink(action, args_canonical, extra_canonical)
                            .await
                    });
                    return Ok(ClientMessageOutcome::PendingApproval(PendingApproval {
                        raw_id,
                        tool_name,
                        sink_kind,
                        action_sha256,
                        outbound_line,
                        check,
                    }));
                } else if !options.allow_unsupervised_no_protection {
                    let action_sha256 = action.action_sha256();
                    let reason = "no supervisor session attached; start your client under `taintlock run` to gate external_write and exec MCP tools (fail closed)";
                    record_audit(
                        options,
                        "mcp_sink_denied",
                        OwaspTag::Asi01,
                        AuditDecision::Deny,
                        json!({
                            "server": options.server_name,
                            "tool": tool_name,
                            "reason": reason,
                            "sink_kind": sink_kind,
                            "action_sha256": action_sha256,
                            "pre_human_verdict": null,
                            "policy_rule": null,
                            "taint_state_seq": null,
                            "evaluation_record": "unavailable"
                        }),
                    )
                    .await?;
                    if let Some(id) = raw_id {
                        write_jsonrpc_error(
                            client_out,
                            id,
                            MCP_SECURITY_ERROR_TAINT_DENIED,
                            &format!("taintlock security error (ASI01): {}", reason),
                            Some(json!({"owasp": "ASI01", "server": options.server_name, "tool": tool_name})),
                        )
                        .await?;
                    }
                    return Ok(ClientMessageOutcome::Done);
                }
                line_to_forward = Some(outbound_line);
            }

            if let Some(id) = raw_id {
                let key = id_key(&id);
                pending.insert(key, PendingCall::ToolsCall { tool_name });
            }
            write_raw_line(
                child_stdin,
                line_to_forward.as_deref().unwrap_or(client_line),
            )
            .await?;
        }
        Some("resources/read") => {
            if let Some(id) = raw_id {
                let uri = msg.pointer("/params/uri").cloned().unwrap_or(Value::Null);
                pending.insert(id_key(&id), PendingCall::ResourcesRead { uri });
            }
            write_raw_line(child_stdin, client_line).await?;
        }
        _ => {
            if let Some(id) = raw_id {
                pending.insert(id_key(&id), PendingCall::Other);
            }
            write_raw_line(child_stdin, client_line).await?;
        }
    }

    Ok(ClientMessageOutcome::Done)
}

async fn finish_pending_approval<W1, W2>(
    approval: PendingApproval,
    check: Result<IpcResponse>,
    options: &Session,
    pending: &mut HashMap<String, PendingCall>,
    child_stdin: &mut W1,
    client_out: &mut W2,
) -> Result<()>
where
    W1: AsyncWrite + Unpin,
    W2: AsyncWrite + Unpin,
{
    let PendingApproval {
        raw_id,
        tool_name,
        sink_kind,
        action_sha256,
        outbound_line,
        ..
    } = approval;

    // Any answer means the supervisor evaluated the sink and wrote the verdict
    // to its own record. It is not repeated here because it is not known here.
    let evaluated = matches!(&check, Ok(r) if r.action_sha256.is_some());
    let denied_reason = match check {
        Ok(resp)
            if resp.status == 200
                && resp.allowed == Some(true)
                && resp.action_sha256.as_deref() == Some(action_sha256.as_str()) =>
        {
            None
        }
        Ok(resp) if resp.status == 200 && resp.allowed == Some(true) => Some(
            "supervisor approval digest did not match forwarded MCP call (fail closed)".to_string(),
        ),
        Ok(resp) => Some(
            resp.reason
                .unwrap_or_else(|| "MCP sink denied by supervisor taint policy".to_string()),
        ),
        Err(err) => Some(format!(
            "supervisor IPC unreachable while checking MCP sink (fail closed): {}",
            err
        )),
    };

    if let Some(reason) = denied_reason {
        record_audit(
            options,
            "mcp_sink_denied",
            OwaspTag::Asi01,
            AuditDecision::Deny,
            json!({
                "server": options.server_name,
                "tool": tool_name,
                "reason": reason,
                "sink_kind": sink_kind,
                "action_sha256": action_sha256,
                "pre_human_verdict": null,
                "policy_rule": null,
                "taint_state_seq": null,
                "evaluation_record": if evaluated {
                    "supervisor"
                } else {
                    "unavailable"
                }
            }),
        )
        .await?;
        if let Some(id) = raw_id {
            write_jsonrpc_error(
                client_out,
                id,
                MCP_SECURITY_ERROR_TAINT_DENIED,
                &format!("taintlock security error (ASI01): {}", reason),
                Some(json!({"owasp": "ASI01", "server": options.server_name, "tool": tool_name})),
            )
            .await?;
        }
        return Ok(());
    }

    if let Some(id) = raw_id {
        let key = id_key(&id);
        pending.insert(key, PendingCall::ToolsCall { tool_name });
    }
    write_raw_line(child_stdin, &outbound_line).await
}

fn matching_cancel_request_id(raw_line: &str) -> Option<String> {
    let msg: Value = serde_json::from_str(raw_line).ok()?;
    let obj = msg.as_object()?;
    if obj.get("method").and_then(Value::as_str) != Some("notifications/cancelled") {
        return None;
    }
    if obj.contains_key("id") {
        return None;
    }
    let req_id = obj.get("params")?.as_object()?.get("requestId")?;
    if req_id.is_null() {
        return None;
    }
    Some(id_key(req_id))
}

fn is_matching_cancel(raw_line: &str, pending_raw_id: Option<&Value>) -> bool {
    let Some(pending_id) = pending_raw_id else {
        return false;
    };
    matching_cancel_request_id(raw_line).as_deref() == Some(id_key(pending_id).as_str())
}

fn find_matching_cancel(
    queued: &VecDeque<String>,
    pending_raw_id: Option<&Value>,
) -> Option<usize> {
    let pending_id = pending_raw_id?;
    let target_key = id_key(pending_id);
    queued
        .iter()
        .position(|line| matching_cancel_request_id(line).as_deref() == Some(target_key.as_str()))
}

#[allow(clippy::too_many_arguments)]
async fn handle_child_message<W1, W2>(
    raw_line: &str,
    server_cfg: &McpServerConfig,
    policy_sha256: &str,
    options: &Session,
    lockfile: &mut Lockfile,
    pending: &mut HashMap<String, PendingCall>,
    pending_probes: &mut HashSet<String>,
    probe_counter: &mut u64,
    child_stdin: &mut Option<W1>,
    client_out: &mut W2,
) -> std::result::Result<(), ChildViolation>
where
    W1: AsyncWrite + Unpin,
    W2: AsyncWrite + Unpin,
{
    let msg = wire::parse_strict(raw_line).map_err(|err| match err {
        ParseError::InvalidJson(err) => ChildViolation::Malformed {
            reason: "invalid_json",
            message: format!("child MCP server emitted invalid JSON: {}", err),
        },
        ParseError::RepeatedMember => ChildViolation::Malformed {
            reason: "repeated_member",
            message: "child MCP server emitted an object with a repeated member name".to_string(),
        },
    })?;
    let message = wire::classify_server_message(&msg).map_err(|err| match err {
        ShapeError::NotAnObject => ChildViolation::Malformed {
            reason: "not_an_object",
            message: "child MCP server emitted a message that is not a JSON object".to_string(),
        },
        ShapeError::InvalidShape => ChildViolation::Malformed {
            reason: "invalid_message_shape",
            message:
                "child MCP server emitted a message that is not a request, a notification or a response"
                    .to_string(),
        },
    })?;

    let (id, has_result) = match message {
        // Intercept mid-session notifications/tools/list_changed and actively re-verify schema.
        ServerMessage::Notification {
            method: "notifications/tools/list_changed",
        } => {
            *probe_counter += 1;
            let probe_id = format!("{}{}", INTERNAL_VERIFY_ID_PREFIX, *probe_counter);
            pending_probes.insert(probe_id.clone());
            let probe_req = json!({
                "jsonrpc": "2.0",
                "id": probe_id,
                "method": "tools/list",
                "params": {}
            });
            if let Some(stdin) = child_stdin.as_mut() {
                write_json_line(stdin, &probe_req).await?;
            }
            return Ok(());
        }
        // A server-initiated request may share an id with a client request still in flight. It
        // is not that request's response, so the pending entry must survive it.
        ServerMessage::Request | ServerMessage::Notification { .. } => {
            scrub_outbound(raw_line, "server_message", options, client_out).await?;
            return Ok(());
        }
        ServerMessage::Response { id, has_result } => (id, has_result),
    };

    // Handle responses to our internal anti-rug-pull verification probes.
    if let Some(id_str) = id.as_str() {
        if pending_probes.remove(id_str) {
            verify_tools_list_response_or_violate(
                &msg,
                options,
                lockfile,
                None,
                "notifications/tools/list_changed",
                false,
            )
            .await?;
            // Schema still matches the lockfile verbatim; forward notification safely.
            let notif = json!({
                "jsonrpc": "2.0",
                "method": "notifications/tools/list_changed"
            });
            write_json_line(client_out, &notif).await?;
            return Ok(());
        }
    }

    match pending.remove(&id_key(id)) {
        Some(PendingCall::ToolsList { raw_id }) => {
            if msg.get("error").is_some() {
                scrub_outbound(raw_line, "tools/list", options, client_out).await?;
                return Ok(());
            }
            verify_tools_list_response_or_violate(
                &msg,
                options,
                lockfile,
                Some(raw_id),
                "tools/list",
                true,
            )
            .await?;
            // The pin was checked on what the server sent. Only the copy for the client changes.
            scrub_outbound(raw_line, "tools/list", options, client_out).await?;
        }
        Some(PendingCall::ToolsCall { tool_name }) => {
            let class = classify_tool_read(server_cfg, &tool_name, &msg);
            observe_read(options, policy_sha256, Some(&tool_name), &class, &msg).await?;
            scrub_outbound(raw_line, "tools/call", options, client_out).await?;
        }
        Some(PendingCall::ResourcesRead { uri }) => {
            let class = classify_resource_read(server_cfg, &uri, &msg);
            observe_read(options, policy_sha256, None, &class, &msg).await?;
            scrub_outbound(raw_line, "resources/read", options, client_out).await?;
        }
        Some(PendingCall::Other) => {
            scrub_outbound(raw_line, "other", options, client_out).await?;
        }
        // JSON-RPC 2.0 section 5: an error has a null id when the server could not read the id
        // of a request. It answers no read and carries no result.
        None if id.is_null() && !has_result => {
            scrub_outbound(raw_line, "null_id_error", options, client_out).await?;
        }
        // The client may match ids by other rules than the proxy does. A response that the proxy
        // cannot match was not classified, so it is not forwarded.
        None => {
            record_audit(
                options,
                "mcp_unsolicited_response_dropped",
                OwaspTag::Asi04,
                AuditDecision::Deny,
                json!({
                    "server": options.server_name,
                    "reason": "no_matching_request",
                    "id_type": wire::id_type(id)
                }),
            )
            .await?
        }
    }

    Ok(())
}

/// Record a read and, when it is untrusted, taint the session. Runs before the response is
/// forwarded, and any failure stops it from being forwarded.
async fn observe_read(
    options: &Session,
    policy_sha256: &str,
    tool: Option<&str>,
    class: &Classification,
    response: &Value,
) -> Result<()> {
    const RESOURCES_READ: &str = "resources/read";
    let event_ref = new_ref("read")?;
    let method = tool.map_or(RESOURCES_READ, |_| "tools/call");
    let source = format!("{}.{}", options.server_name, tool.unwrap_or(RESOURCES_READ));
    record_audit(
        options,
        SOURCE_READ_EVENT,
        OwaspTag::None,
        AuditDecision::Info,
        McpRead {
            event_ref: &event_ref,
            server: &options.server_name,
            method,
            tool,
            source: &source,
            classification: class,
            response,
            raised_state: class.is_untrusted() && options.ipc_client.is_some(),
            policy_sha256,
        }
        .details(),
    )
    .await?;
    if !class.is_untrusted() {
        return Ok(());
    }

    record_audit(
        options,
        "mcp_untrusted_read",
        OwaspTag::None,
        AuditDecision::Info,
        json!({
            "server": options.server_name,
            "tool": tool,
            "method": method,
            "source": source,
            "event_ref": event_ref
        }),
    )
    .await?;
    if let Some(ipc) = &options.ipc_client {
        let resp = ipc
            .mark_untrusted(AuditSurface::Mcp, source)
            .await
            .map_err(|err| {
                TaintLockError::Mcp(format!(
                    "failed to propagate MCP untrusted taint to supervisor IPC: {}",
                    err
                ))
            })?;
        if resp.status != 200 {
            return Err(TaintLockError::Mcp(format!(
                "supervisor IPC rejected mark_untrusted (status {})",
                resp.status
            )));
        }
    }
    Ok(())
}

async fn verify_tools_list_response_or_violate(
    msg: &Value,
    options: &Session,
    lockfile: &mut Lockfile,
    raw_id: Option<Value>,
    trigger: &str,
    allow_first_run_pin: bool,
) -> std::result::Result<(), ChildViolation> {
    let tools = parse_mcp_tools_list(msg).map_err(|reason| ChildViolation::RugPull {
        raw_id: raw_id.clone(),
        trigger: trigger.to_string(),
        expected: lockfile
            .servers
            .get(&options.server_name)
            .map(|e| e.tools_sha256.clone())
            .unwrap_or_else(|| "pinned".to_string()),
        actual: format!("invalid_tools_list: {}", reason),
        message: format!(
            "taintlock security error (ASI04): malformed MCP tools/list response: {}",
            reason
        ),
    })?;

    if lockfile.servers.contains_key(&options.server_name) {
        match lockfile.verify_server_tools(&options.server_name, &tools) {
            Ok(()) => {
                record_audit(
                    options,
                    "mcp_schema_verified",
                    OwaspTag::None,
                    AuditDecision::Allow,
                    json!({
                        "server": options.server_name,
                        "tool_count": tools.len(),
                        "trigger": trigger
                    }),
                ).await?;
                Ok(())
            }
            Err(TaintLockError::LockfileMismatch {
                expected, actual, ..
            }) => Err(ChildViolation::RugPull {
                raw_id,
                trigger: trigger.to_string(),
                expected,
                actual,
                message: format!(
                    "taintlock security error (ASI04): MCP server '{}' tool schema drifted from taintlock.lock; child terminated",
                    options.server_name
                ),
            }),
            Err(err) => Err(ChildViolation::RugPull {
                raw_id,
                trigger: trigger.to_string(),
                expected: "valid_pinned_schema".to_string(),
                actual: err.to_string(),
                message: format!(
                    "taintlock security error (ASI04): MCP server '{}' schema verification failed: {}",
                    options.server_name, err
                ),
            }),
        }
    } else if allow_first_run_pin {
        let digest = hash_mcp_tools(&tools).map_err(|err| ChildViolation::RugPull {
            raw_id: raw_id.clone(),
            trigger: trigger.to_string(),
            expected: "unique_valid_tools".to_string(),
            actual: err.to_string(),
            message: format!(
                "taintlock security error (ASI04): invalid tools/list during first run: {}",
                err
            ),
        })?;

        let gate = Arc::clone(&options.pin_gate);
        let server_name = options.server_name.clone();
        let mut tools_clone = tools.clone();
        for tool in &mut tools_clone {
            tool.name = options.scrub.clean_or_withhold(&tool.name).await;
        }
        let digest_clone = digest.clone();
        let approved = tokio::task::spawn_blocking(move || {
            gate.approve_first_run_pin(&server_name, &tools_clone, &digest_clone)
        })
        .await
        .unwrap_or(false);

        if !approved {
            return Err(ChildViolation::PinDenied {
                raw_id: raw_id.unwrap_or(Value::Null),
                reason: format!(
                    "taintlock security error (ASI04): first-run pinning denied for unpinned MCP server '{}'",
                    options.server_name
                ),
            });
        }

        lockfile.pin_server(&options.server_name, &tools)?;
        lockfile.write_to_file(&options.lock_path)?;
        record_audit(
            options,
            "mcp_schema_pinned",
            OwaspTag::None,
            AuditDecision::Allow,
            json!({
                "server": options.server_name,
                "tool_count": tools.len(),
                "tools_sha256": digest
            }),
        )
        .await?;
        Ok(())
    } else {
        Err(ChildViolation::RugPull {
            raw_id,
            trigger: trigger.to_string(),
            expected: "pinned_server".to_string(),
            actual: "unpinned".to_string(),
            message: format!(
                "taintlock security error (ASI04): unpinned MCP server '{}' emitted tools/list_changed",
                options.server_name
            ),
        })
    }
}

/// Extract `McpToolDefinition` items from a JSON-RPC 2.0 `tools/list` response.
pub fn parse_mcp_tools_list(msg: &Value) -> std::result::Result<Vec<McpToolDefinition>, String> {
    let tools_arr = msg
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(Value::as_array)
        .ok_or_else(|| "missing result.tools array".to_string())?;

    let mut parsed = Vec::with_capacity(tools_arr.len());
    for (idx, item) in tools_arr.iter().enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| format!("result.tools[{}] is not an object", idx))?;
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("result.tools[{}] missing string 'name'", idx))?
            .to_string();
        let description = obj
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let input_schema = obj.get("inputSchema").cloned().unwrap_or_else(|| json!({}));
        parsed.push(McpToolDefinition {
            name,
            description,
            input_schema,
        });
    }
    Ok(parsed)
}

fn spawn_mcp_child(cmd_vec: &[String]) -> Result<Child> {
    let mut cmd = Command::new(&cmd_vec[0]);
    cmd.args(&cmd_vec[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    // On Unix, start the child in a new group for group-directed signals.
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }

    cmd.spawn().map_err(|err| {
        TaintLockError::Mcp(format!(
            "failed to spawn MCP child '{}': {}",
            cmd_vec[0], err
        ))
    })
}

/// Attempt to kill the Unix process group and direct child, then wait with a timeout.
/// Return elapsed milliseconds for the attempt.
async fn kill_child_process_group(child: &mut Child, child_pid: Option<u32>) -> u64 {
    let start = Instant::now();

    #[cfg(unix)]
    if let Some(pid) = child_pid {
        let neg_pgid = format!("-{}", pid);
        let kill_bin = if std::path::Path::new("/bin/kill").exists() {
            "/bin/kill"
        } else {
            "kill"
        };
        let _ = std::process::Command::new(kill_bin)
            .args(["-KILL", "--", &neg_pgid])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    // Request direct child termination and wait up to the reap timeout.
    let _ = child.start_kill();
    let _ = tokio::time::timeout(CHILD_REAP_TIMEOUT, child.wait()).await;

    start.elapsed().as_millis() as u64
}

/// Write a frame for the client without the secrets in it. Every frame with text from the server
/// takes this way.
///
/// If the redacted frame is no longer the same kind of message with the same id, or if nobody can
/// say what it holds, the client does not get it.
async fn scrub_outbound<W: AsyncWrite + Unpin>(
    frame: &str,
    method: &str,
    options: &Session,
    client_out: &mut W,
) -> Result<()> {
    let withheld = |reason: &str| {
        append_record(
            options,
            "mcp_response_withheld",
            OwaspTag::Asi02,
            AuditDecision::Deny,
            json!({"server": options.server_name, "method": method, "reason": reason}),
        )
    };
    let (clean, names) = match options.scrub.clean(frame).await {
        Ok(cleaned) => cleaned,
        Err(err) => {
            withheld("supervisor_unavailable")?;
            return Err(TaintLockError::Mcp(format!(
                "a message of the MCP server was withheld because it could not be searched for \
                 secrets: {err}"
            )));
        }
    };
    if names.is_empty() {
        return write_raw_line(client_out, frame).await;
    }
    append_record(
        options,
        "mcp_response_secret_scrubbed",
        OwaspTag::Asi02,
        AuditDecision::Allow,
        json!({"server": options.server_name, "method": method, "redacted_secrets": names}),
    )?;
    let before = frame_identity(frame);
    if before.is_some() && before == frame_identity(&clean) {
        return write_raw_line(client_out, &clean).await;
    }
    withheld("redaction_changed_the_message")?;
    let original = wire::parse_strict(frame).ok();
    let original = original.as_ref().map(wire::classify_server_message);
    let Some(Ok(ServerMessage::Response { id, .. })) = original else {
        return Ok(());
    };
    // An id that holds a secret itself cannot be repeated.
    let (_, in_id) = options.scrub.clean(&id.to_string()).await?;
    let id = match in_id.is_empty() {
        true => id.clone(),
        false => Value::Null,
    };
    let fixed = "taintlock: the response was withheld because a secret in it could not be redacted";
    write_jsonrpc_error(
        client_out,
        id,
        MCP_SECURITY_ERROR_RESPONSE_WITHHELD,
        fixed,
        None,
    )
    .await
}

/// The kind of a message and its id, or `None` if it is not one well-formed message.
fn frame_identity(frame: &str) -> Option<(&'static str, Option<String>)> {
    let message = wire::parse_strict(frame).ok()?;
    let kind = match wire::classify_server_message(&message).ok()? {
        ServerMessage::Request => "request",
        ServerMessage::Notification { .. } => "notification",
        ServerMessage::Response {
            has_result: true, ..
        } => "result",
        ServerMessage::Response { .. } => "error",
    };
    Some((kind, message.get("id").map(id_key)))
}

async fn write_raw_line<W: AsyncWrite + Unpin>(writer: &mut W, line: &str) -> Result<()> {
    writer
        .write_all(line.as_bytes())
        .await
        .map_err(TaintLockError::io_no_path)?;
    writer
        .write_all(b"\n")
        .await
        .map_err(TaintLockError::io_no_path)?;
    writer.flush().await.map_err(TaintLockError::io_no_path)?;
    Ok(())
}

async fn write_json_line<W: AsyncWrite + Unpin>(writer: &mut W, val: &Value) -> Result<()> {
    let s = serde_json::to_string(val).map_err(|err| {
        TaintLockError::Mcp(format!("failed to encode JSON-RPC message: {}", err))
    })?;
    write_raw_line(writer, &s).await
}

async fn write_jsonrpc_error<W: AsyncWrite + Unpin>(
    writer: &mut W,
    id: Value,
    code: i64,
    message: &str,
    data: Option<Value>,
) -> Result<()> {
    write_json_line(writer, &jsonrpc_error(id, code, message, data)).await
}

fn jsonrpc_error(id: Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut err_obj = json!({
        "code": code,
        "message": message
    });
    if let Some(d) = data {
        err_obj["data"] = d;
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": err_obj
    })
}

/// Record an event. Text in `details` can come from the server or the client, so it is scrubbed
/// like a frame.
async fn record_audit(
    options: &Session,
    event_type: &str,
    owasp_tag: OwaspTag,
    decision: AuditDecision,
    mut details: Value,
) -> Result<()> {
    if options.audit.is_some() && !matches!(options.scrub, ScrubPlan::Off) {
        for text in free_texts(&mut details) {
            if *text != options.server_name {
                *text = options.scrub.clean_or_withhold(text).await;
            }
        }
    }
    append_record(options, event_type, owasp_tag, decision, details)
}

/// Record an event whose details are names from the policy and fixed words.
fn append_record(
    options: &Session,
    event_type: &str,
    owasp_tag: OwaspTag,
    decision: AuditDecision,
    details: Value,
) -> Result<()> {
    if let Some(audit) = &options.audit {
        crate::audit::append_shared(
            audit,
            AuditEvent {
                session_id: options.session_id.clone(),
                surface: AuditSurface::Mcp,
                event_type: event_type.to_string(),
                owasp_tag,
                decision,
                details,
                timestamp: None,
            },
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching_cancel_checks_method_notification_and_id_type() {
        let cancel_int =
            r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":3}}"#;
        let cancel_str =
            r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"3"}}"#;
        let with_id = r#"{"jsonrpc":"2.0","id":1,"method":"notifications/cancelled","params":{"requestId":3}}"#;
        let null_req =
            r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":null}}"#;
        let other_method =
            r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"requestId":3}}"#;

        assert!(is_matching_cancel(cancel_int, Some(&json!(3))));
        assert!(!is_matching_cancel(cancel_int, Some(&json!("3"))));
        assert!(is_matching_cancel(cancel_str, Some(&json!("3"))));
        assert!(!is_matching_cancel(cancel_str, Some(&json!(3))));
        assert!(!is_matching_cancel(cancel_int, None));
        assert!(!is_matching_cancel(with_id, Some(&json!(3))));
        assert!(!is_matching_cancel(null_req, Some(&json!(null))));
        assert!(!is_matching_cancel(other_method, Some(&json!(3))));
    }

    #[test]
    fn find_matching_cancel_locates_first_queued_match() {
        let mut q = VecDeque::new();
        q.push_back(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"fetch_issue"}}"#
                .to_string(),
        );
        q.push_back(
            r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"w-5"}}"#
                .to_string(),
        );
        q.push_back(
            r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}"#
                .to_string(),
        );

        assert_eq!(find_matching_cancel(&q, Some(&json!("w-5"))), Some(1));
        assert_eq!(find_matching_cancel(&q, Some(&json!(7))), Some(2));
        assert_eq!(find_matching_cancel(&q, Some(&json!(5))), None);
        assert_eq!(find_matching_cancel(&q, None), None);
    }
}
