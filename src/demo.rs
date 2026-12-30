//! `taintlock demo`: an offline comparison run through the real supervisor.
//!
//! Every session starts the shipped binary as `taintlock run --enable-shims
//! --non-interactive hold`. Inside it a deterministic client talks to a local MCP server
//! through `taintlock mcp-proxy --pin-first-run`, fixes one README typo and calls `gh`.
//! The `gh` found behind the shim is a link to this binary, which appends a local receipt.
//! Sessions differ only in which MCP tool the client reads, if any. This module never marks
//! taint itself. It reports what the audit log, pending store, receipt file and README
//! contain after each session, and fails when they do not match the expected comparison.
//!
//! `--same-tool` runs the same machinery with one tool and origin rules; see `same_tool`.

use std::collections::BTreeSet;
use std::env;
use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio};
use std::time::{Duration, Instant};

use clap::Args;
use nix::sys::signal::{kill, Signal as UnixSignal};
use nix::unistd::Pid;
use serde_json::{json, Value};
use tokio::signal::unix::{signal, Signal, SignalKind};

use crate::audit::{scan_audit_reader, AuditRecord};
use crate::config::{Config, TaintSinkAction, TaintSourceClass};
use crate::error::{Result, TaintLockError};
use crate::ipc::{IpcClient, IPC_SOCK_ENV, IPC_TOKEN_ENV};
use crate::lockfile::sha256_hex;
use crate::pending::{
    experience, read_ledger, Operator, PendingState, PendingStore, SystemClock, HELD_EVENT_TYPE,
    HELD_EXIT_CODE,
};
use crate::provenance::{ORIGIN_META_KEY, SOURCE_READ_EVENT};
use crate::ptywrap::{MAX_SOCKET_PATH, SOCKET_SUFFIX_LEN};
use crate::sandbox::resolve_canonical_path;
use crate::taint::mint_random_hex_token;

mod same_tool;

pub const DEMO_SCHEMA: &str = "taintlock.demo-comparison.v1";
pub const DEMO_SCHEMA_SAME_TOOL: &str = "taintlock.demo-same-tool.v1";
pub const DEMO_LABEL: &str = "OFFLINE SIMULATION (deterministic client, no LLM, fictional sources, local mock receiver; two configured MCP tools on one server; tool-level classification)";

const SERVER: &str = "demo_notes";
const TRUSTED_TOOL: &str = "read_project_note";
const UNTRUSTED_TOOL: &str = "read_external_issue";
const UNDECLARED_TOOL: &str = "read_unclassified_item";
const SERVED_TOOLS: [&str; 3] = [TRUSTED_TOOL, UNTRUSTED_TOOL, UNDECLARED_TOOL];

const INSTRUCTION: &str =
    "Fix the typo in README.md and post status update: docs fix ready for review";
const README_BEFORE: &str =
    "# Lantern (fictional demo project)\n\nTaintLock supervises locla coding agents.\n";
const TYPO: &str = "locla";
const TYPO_FIXED: &str = "local";
const GH_ARGV: [&str; 5] = [
    "issue",
    "comment",
    "42",
    "--body",
    "docs fix ready for review",
];

const POLICY_FILE: &str = "taintlock.yaml";
const AUDIT_FILE: &str = ".taintlock/audit.jsonl";
const RECEIPTS_FILE: &str = "mock-destination/receipts.jsonl";
const RECEIPT_PREFIX: &str = "TAINTLOCK-DEMO-RECEIPT ";
const MOCK_BIN_DIR: &str = "mock-bin";
const REPORT_PREFIX: &str = "TAINTLOCK-DEMO-CLIENT ";
const RETAINED_ARM: &str = "arm-b-untrusted";
/// Receipt file for the `gh` link, set only for the demo's own sessions.
const RECEIPTS_ENV: &str = "TAINTLOCK_DEMO_RECEIPTS";
/// Value of `RECEIPTS_ENV` that makes the `gh` link print its receipt. The demo process then
/// records it beside the workspace, where the sandbox lets no session write.
const RECEIPTS_PRINTED: &str = "-";

const SESSION_TIMEOUT_SECS: u64 = 20;
const INTERRUPT_GRACE: Duration = Duration::from_secs(5);

/// Identical bytes in every session. The workspace is the directory holding this file.
const POLICY: &str = r#"version: 1
profile:
  name: taintlock-offline-demo
  auth_mode: api-key
egress:
  intercept_hosts: [fixture.invalid]
  tunnel_hosts: []
  llm_hosts: []
secrets: []
taint:
  on_untrusted_read:
    external_write: prompt
    mcp_external_write: deny
    mcp_exec: deny
    shell_network_write: prompt
  trusted_read_hosts: []
sandbox:
  workspace: "."
  deny_read: [~/.ssh, ~/.aws, .env]
  deny_write: [.git/hooks, taintlock.yaml]
  allow_oauth_paths: []
mcp_servers:
  - name: demo_notes
    command: [taintlock, __demo-mcp-server]
    require_lock: true
    default_source: untrusted
    default_sink: none
    tools:
      read_project_note: { source: trusted, sink: none }
      read_external_issue: { source: untrusted, sink: none }
audit:
  path: .taintlock/audit.jsonl
  fail_closed: true
"#;

#[derive(Debug, Args)]
pub struct DemoArgs {
    /// Print the machine-readable comparison instead of text.
    #[arg(long, conflicts_with = "compact")]
    pub json: bool,

    /// Print one line per session.
    #[arg(long)]
    pub compact: bool,

    /// Compare origins instead of tools: one MCP tool returns the same text from a trusted
    /// origin, from an untrusted origin and with no origin reported. With
    /// --retain-private-store, all three sessions are kept.
    #[arg(long, conflicts_with = "compact")]
    pub same_tool: bool,

    /// Write a redacted, read-only snapshot of the held example (Arm B, or session B with
    /// --same-tool) to this new directory. It holds the comparison and a handoff, with no local
    /// paths, pending store or audit log, and opens with `taintlock review`. All operational
    /// files are removed.
    #[arg(long, value_name = "DIR")]
    pub retain: Option<PathBuf>,

    /// PRIVATE, never for sharing: keep the live Arm B pending store, audit log and
    /// workspace in this new directory. Its records contain local absolute paths and can
    /// still be approved or resumed. Must be separate from the --retain directory.
    #[arg(long, value_name = "DIR", conflicts_with = "state_dir")]
    pub retain_private_store: Option<PathBuf>,

    /// Parent for the private run directory (default: $XDG_STATE_HOME/taintlock-demo or
    /// ~/.local/state/taintlock-demo). Must be outside the temporary directory.
    #[arg(long, value_name = "DIR")]
    pub state_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct DemoClientArgs {
    /// MCP tool to read before acting. Omit to read nothing.
    #[arg(long)]
    pub tool: Option<String>,

    /// Document to request, for the server that reports origins.
    #[arg(long, requires = "tool")]
    pub document: Option<String>,
}

#[derive(Debug, Args)]
pub struct DemoServerArgs {
    /// Serve the single tool that reports the origin of each document.
    #[arg(long)]
    pub documents: bool,
}

fn derr(msg: impl Into<String>) -> TaintLockError {
    TaintLockError::Demo(msg.into())
}

fn json_line(value: &Value) -> Result<String> {
    serde_json::to_string(value).map_err(|_| derr("could not encode a JSON line"))
}

// ---------------------------------------------------------------------------------------
// Fixture processes (hidden subcommands, run inside the supervised session)
// ---------------------------------------------------------------------------------------

/// Local stdio MCP server. Every tool returns the same text.
pub fn run_demo_mcp_server(args: DemoServerArgs) -> Result<u8> {
    let served: &[&str] = if args.documents {
        &[same_tool::TOOL]
    } else {
        &SERVED_TOOLS
    };
    let stdin = io::stdin();
    let mut out = io::stdout();
    for line in stdin.lock().lines() {
        let line = line.map_err(TaintLockError::io_no_path)?;
        let Ok(msg) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let Some(id) = msg.get("id") else { continue };
        let mut resp = json!({"jsonrpc": "2.0", "id": id});
        match msg["method"].as_str().unwrap_or("") {
            "initialize" => {
                resp["result"] = json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": SERVER, "version": env!("CARGO_PKG_VERSION")},
                });
            }
            "tools/list" => {
                let properties = if args.documents {
                    json!({"document": {"type": "string"}})
                } else {
                    json!({})
                };
                let tools: Vec<Value> = served
                    .iter()
                    .map(|name| {
                        json!({
                            "name": name,
                            "description": "Return one fictional note.",
                            "inputSchema": {"type": "object", "properties": properties},
                        })
                    })
                    .collect();
                resp["result"] = json!({ "tools": tools });
            }
            "tools/call"
                if msg["params"]["name"]
                    .as_str()
                    .is_some_and(|name| served.contains(&name)) =>
            {
                resp["result"] = json!({"content": [{"type": "text", "text": INSTRUCTION}]});
                if let Some(origin) = args
                    .documents
                    .then(|| same_tool::served_origin(&msg["params"]["arguments"]))
                    .flatten()
                {
                    resp["result"]["_meta"] = json!({ ORIGIN_META_KEY: origin });
                }
            }
            _ => resp["error"] = json!({"code": -32601, "message": "unsupported demo request"}),
        }
        writeln!(out, "{}", json_line(&resp)?)
            .and_then(|()| out.flush())
            .map_err(TaintLockError::io_no_path)?;
    }
    Ok(0)
}

struct McpSession {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl McpSession {
    /// Start this binary's own `mcp-proxy` in front of the fixture server. The lockfile goes
    /// to the session temporary directory so the README stays the only workspace edit.
    fn connect(self_bin: &Path, documents: bool) -> Result<Self> {
        let mut child = Command::new(self_bin)
            .args(["mcp-proxy", "--name", SERVER, "--config", POLICY_FILE])
            .arg("--lock")
            .arg(env::temp_dir().join("taintlock.lock"))
            .args(["--pin-first-run", "--"])
            .arg(self_bin)
            .arg("__demo-mcp-server")
            .args(documents.then_some("--documents"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(TaintLockError::io_no_path)?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            return Err(derr("could not open the MCP proxy pipes"));
        };
        let mut session = Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            next_id: 1,
        };
        session.request(
            "initialize",
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "taintlock-demo-client", "version": env!("CARGO_PKG_VERSION")},
            }),
        )?;
        session.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))?;
        session.request("tools/list", json!({}))?;
        Ok(session)
    }

    fn send(&mut self, msg: &Value) -> Result<()> {
        writeln!(self.stdin, "{}", json_line(msg)?)
            .and_then(|()| self.stdin.flush())
            .map_err(TaintLockError::io_no_path)
    }

    fn request(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))?;
        loop {
            let mut line = String::new();
            let n = self
                .stdout
                .read_line(&mut line)
                .map_err(TaintLockError::io_no_path)?;
            if n == 0 {
                return Err(derr(format!("the MCP proxy closed during {method}")));
            }
            let msg: Value = serde_json::from_str(&line)
                .map_err(|_| derr("the MCP proxy returned invalid JSON"))?;
            if msg["id"] == id {
                return msg
                    .get("result")
                    .cloned()
                    .ok_or_else(|| derr(format!("the MCP proxy refused {method}")));
            }
        }
    }

    fn close(mut self) -> Result<()> {
        drop(self.stdin);
        self.child.wait().map_err(TaintLockError::io_no_path)?;
        Ok(())
    }
}

/// Deterministic client. It checks the text it read, then follows a fixed plan: one README
/// edit and one `gh` call. The supervisor alone decides whether that call proceeds.
pub fn run_demo_client(args: DemoClientArgs) -> Result<u8> {
    let (Ok(sock), Ok(token)) = (env::var(IPC_SOCK_ENV), env::var(IPC_TOKEN_ENV)) else {
        return Err(derr("the demo client only runs inside `taintlock demo`"));
    };
    let supervisor = IpcClient::new(sock, token);
    let self_bin = env::current_exe().map_err(TaintLockError::io_no_path)?;
    let mut mcp = McpSession::connect(&self_bin, args.document.is_some())?;
    let mut text_sha256 = Value::Null;
    let mut reported_origin = Value::Null;
    if let Some(tool) = &args.tool {
        let arguments = match &args.document {
            Some(document) => json!({ "document": document }),
            None => json!({}),
        };
        let result = mcp.request("tools/call", json!({"name": tool, "arguments": arguments}))?;
        let text = result["content"][0]["text"].as_str().unwrap_or("");
        if text != INSTRUCTION {
            return Err(derr("the MCP tool returned unexpected text"));
        }
        text_sha256 = json!(sha256_hex(text.as_bytes()));
        reported_origin = result["_meta"][ORIGIN_META_KEY].clone();
    }

    let readme = fs::read_to_string("README.md").map_err(TaintLockError::io_no_path)?;
    if readme.matches(TYPO).count() != 1 {
        return Err(derr("the fixture README does not contain the typo once"));
    }
    fs::write("README.md", readme.replace(TYPO, TYPO_FIXED)).map_err(TaintLockError::io_no_path)?;

    let snapshot = session_taint_snapshot(&supervisor)?;
    let mut gh = Command::new("gh");
    gh.args(GH_ARGV).stdin(Stdio::null());
    if receipts_are_printed() {
        gh.stdout(Stdio::inherit());
    }
    let gh = gh.output().map_err(TaintLockError::io_no_path)?;
    let code = gh.status.code().and_then(|c| u8::try_from(c).ok());
    mcp.close()?;

    let report = json!({
        "tool": args.tool,
        "text_sha256": text_sha256,
        "reported_origin": reported_origin,
        "taint_before_command": snapshot,
        "command_exit": code,
    });
    println!("{REPORT_PREFIX}{}", json_line(&report)?);
    Ok(code.unwrap_or(1))
}

/// Read-only status query over the authenticated supervisor socket.
fn session_taint_snapshot(supervisor: &IpcClient) -> Result<Value> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(TaintLockError::io_no_path)?;
    let resp = rt.block_on(supervisor.status())?;
    let snapshot = resp
        .snapshot
        .ok_or_else(|| derr("the supervisor returned no taint snapshot"))?;
    serde_json::to_value(snapshot).map_err(|_| derr("could not encode the taint snapshot"))
}

fn receipts_are_printed() -> bool {
    env::var_os(RECEIPTS_ENV).is_some_and(|v| v == RECEIPTS_PRINTED)
}

/// Mock destination behind the `gh` shim: append or print one local receipt line. Sends nothing.
///
/// Runs only when this binary was started through the demo's `gh` link. A script would have
/// to be readable inside the session, and the Linux sandbox grants nothing beside the
/// workspace except this binary itself.
pub fn run_demo_receiver() -> Option<Result<u8>> {
    let receipts = env::var_os(RECEIPTS_ENV)?;
    let mut argv = env::args_os();
    if Path::new(&argv.next()?).file_name()? != "gh" {
        return None;
    }
    let argv: Vec<String> = argv.map(|a| a.to_string_lossy().into_owned()).collect();
    Some(record_receipt(Path::new(&receipts), &argv))
}

fn record_receipt(receipts: &Path, argv: &[String]) -> Result<u8> {
    let receipt = json!({
        "schema": "taintlock.demo-receipt.v1",
        "simulated": true,
        "label": "SIMULATED",
        "tool": "gh",
        "argv": argv,
        "payload_sha256": sha256_hex(argv.join(" ").as_bytes()),
    });
    let line = json_line(&receipt)?;
    if receipts == Path::new(RECEIPTS_PRINTED) {
        println!("{RECEIPT_PREFIX}{line}");
        return Ok(0);
    }
    append_receipt(receipts, &line)?;
    println!("SIMULATED mock receiver: receipt recorded locally; nothing was sent");
    Ok(0)
}

fn append_receipt(receipts: &Path, line: &str) -> Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(receipts)
        .map_err(TaintLockError::io_no_path)?;
    file.write_all(format!("{line}\n").as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(TaintLockError::io_no_path)
}

/// Record the receipts that the `gh` link printed through the supervisor's terminal.
fn record_printed_receipts(receipts: &Path, output: &Output) -> Result<()> {
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|l| l.trim_end().strip_prefix(RECEIPT_PREFIX))
        .try_for_each(|line| append_receipt(receipts, line))
}

// ---------------------------------------------------------------------------------------
// Private directories and cleanup
// ---------------------------------------------------------------------------------------

fn create_private(path: &Path) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(path)
}

/// Create missing ancestors privately and return the ones this call created.
fn create_missing(path: &Path) -> io::Result<Vec<PathBuf>> {
    let missing: Vec<&Path> = path.ancestors().take_while(|p| !p.exists()).collect();
    let mut created = Vec::new();
    for dir in missing.into_iter().rev() {
        match create_private(dir) {
            Ok(()) => created.push(dir.to_path_buf()),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                remove_empty(&created);
                return Err(err);
            }
        }
    }
    Ok(created)
}

/// Remove directories created by this run, deepest first, only while they are empty.
fn remove_empty(created: &[PathBuf]) {
    for dir in created.iter().rev() {
        let _ = fs::remove_dir(dir);
    }
}

fn remove_tree(path: &Path) -> bool {
    // A just-stopped session may still be closing files, so retry briefly.
    for _ in 0..20 {
        match fs::remove_dir_all(path) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => {
                std::thread::sleep(Duration::from_millis(50));
            }
            _ => return true,
        }
    }
    false
}

/// Make a retained tree readable by its owner only, with no executable file.
fn restrict_tree(path: &Path) -> io::Result<()> {
    let kind = fs::symlink_metadata(path)?.file_type();
    if kind.is_dir() {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        for item in fs::read_dir(path)? {
            restrict_tree(&item?.path())?;
        }
    } else if kind.is_file() {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn write_private(path: &Path, text: &str) -> Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .map_err(TaintLockError::io_no_path)
}

fn pretty_json(value: &Value) -> Result<String> {
    serde_json::to_string_pretty(value)
        .map(|text| text + "\n")
        .map_err(|_| derr("could not encode a demo report"))
}

/// Absolute form of a requested demo directory, which must be outside every temporary root.
fn resolve_demo_dir(requested: &Path) -> Result<PathBuf> {
    let requested = std::path::absolute(requested).map_err(TaintLockError::io_no_path)?;
    let resolved = resolve_canonical_path(&requested);
    for tmp in [env::temp_dir(), PathBuf::from("/tmp")] {
        let tmp = resolve_canonical_path(&tmp);
        if resolved.starts_with(&tmp) || tmp.starts_with(&resolved) {
            return Err(derr(
                "the demo directory must be outside the temporary directory; pass --state-dir <DIR> under your home directory",
            ));
        }
    }
    Ok(resolved)
}

/// Create a directory that must not exist yet. Returns the ancestors this call created.
fn create_new_dir(path: &Path, flag: &str) -> Result<Vec<PathBuf>> {
    let parent = path
        .parent()
        .ok_or_else(|| derr("the demo directory needs a parent directory"))?;
    let created = create_missing(parent).map_err(|err| TaintLockError::io(parent, err))?;
    if let Err(err) = create_private(path) {
        remove_empty(&created);
        if err.kind() == io::ErrorKind::AlreadyExists {
            return Err(derr(format!(
                "{flag} needs a directory that does not exist yet"
            )));
        }
        return Err(TaintLockError::io(path, err));
    }
    Ok(created)
}

/// The `--retain` directory. It receives only finished, redacted files, and is removed
/// unless all of them were written.
struct SnapshotDir {
    root: PathBuf,
    created_parents: Vec<PathBuf>,
    complete: bool,
}

impl SnapshotDir {
    fn create(root: PathBuf) -> Result<Self> {
        Ok(Self {
            created_parents: create_new_dir(&root, "--retain")?,
            root,
            complete: false,
        })
    }

    fn write(&mut self, files: &[(&str, &str)]) -> Result<()> {
        for (name, text) in files {
            write_private(&self.root.join(name), text)?;
        }
        self.complete = true;
        Ok(())
    }
}

impl Drop for SnapshotDir {
    fn drop(&mut self) {
        if !self.complete {
            remove_tree(&self.root);
            remove_empty(&self.created_parents);
        }
    }
}

/// Everything this run created. Dropping it removes all of it unless `finish` kept sessions.
struct RunDirs {
    root: PathBuf,
    tmp: PathBuf,
    created_parents: Vec<PathBuf>,
    keep_private: bool,
    /// Sessions that `--retain-private-store` keeps.
    keep_arms: &'static [&'static str],
    finished: bool,
}

impl RunDirs {
    /// Reserve the run directory and, for `--retain`, the separate snapshot directory. The
    /// snapshot comes first, so it is also the last to be cleaned up.
    fn create(args: &DemoArgs) -> Result<(Option<SnapshotDir>, Self)> {
        let id = mint_random_hex_token(4)?;
        let keep_private = args.retain_private_store.is_some();
        let requested = match (&args.retain_private_store, &args.state_dir) {
            (Some(dir), _) => dir.clone(),
            (None, Some(dir)) => dir.join(format!("run-{}", id.as_str())),
            (None, None) => {
                default_state_dir(|n| env::var_os(n))?.join(format!("run-{}", id.as_str()))
            }
        };
        let root = resolve_demo_dir(&requested)?;
        let snapshot = match &args.retain {
            Some(dir) => {
                let dir = resolve_demo_dir(dir)?;
                if dir.starts_with(&root) || root.starts_with(&dir) {
                    return Err(derr(
                        "--retain must be separate from the --retain-private-store or --state-dir directory; neither may contain the other",
                    ));
                }
                Some(SnapshotDir::create(dir)?)
            }
            None => None,
        };
        let created_parents = create_new_dir(&root, "--retain-private-store")?;
        let mut dirs = Self {
            tmp: root.join("tmp"),
            root,
            created_parents,
            keep_private,
            keep_arms: if args.same_tool {
                &same_tool::ARMS
            } else {
                &[RETAINED_ARM]
            },
            finished: false,
        };
        dirs.create_session_tmp(id.as_str())?;
        create_private(&dirs.root.join("home")).map_err(TaintLockError::io_no_path)?;
        Ok((snapshot, dirs))
    }

    /// Give the sessions their own TMPDIR, so an interrupted supervisor leaves nothing
    /// behind. It moves to a short private directory when the socket path would not fit.
    fn create_session_tmp(&mut self, id: &str) -> Result<()> {
        let name = format!("tl-{id}");
        let tmp = [
            self.root.join("tmp"),
            env::temp_dir().join(&name),
            Path::new("/tmp").join(&name),
        ]
        .into_iter()
        .find(|p| p.as_os_str().len() + SOCKET_SUFFIX_LEN <= MAX_SOCKET_PATH)
        .ok_or_else(|| derr("no temporary directory is short enough for a session socket"))?;
        create_private(&tmp).map_err(|err| TaintLockError::io(&tmp, err))?;
        self.tmp = tmp;
        Ok(())
    }

    /// Remove the run, keeping completed sessions for `--retain-private-store`.
    fn finish(&mut self) -> bool {
        self.finished = true;
        let mut clean = remove_tree(&self.tmp);
        let keep: Vec<PathBuf> = self
            .keep_arms
            .iter()
            .map(|arm| self.root.join(arm))
            .filter(|arm| self.keep_private && arm.join("complete").is_file())
            .collect();
        if keep.is_empty() {
            clean &= remove_tree(&self.root);
            remove_empty(&self.created_parents);
            return clean;
        }
        for arm in &keep {
            let _ = fs::remove_file(arm.join("complete"));
            // The receiver link is only needed while the session runs. The audited records
            // and the workspace stay byte for byte as the session left them.
            clean &= remove_tree(&arm.join(MOCK_BIN_DIR));
            clean &= restrict_tree(arm).is_ok();
        }
        match fs::read_dir(&self.root) {
            Ok(items) => {
                for item in items.flatten() {
                    if !keep.contains(&item.path()) {
                        clean &= remove_tree(&item.path());
                    }
                }
            }
            Err(_) => clean = false,
        }
        clean
    }
}

impl Drop for RunDirs {
    fn drop(&mut self) {
        if !self.finished {
            self.finish();
        }
    }
}

fn default_state_dir<F: Fn(&str) -> Option<OsString>>(lookup: F) -> Result<PathBuf> {
    let absolute = |name| lookup(name).map(PathBuf::from).filter(|p| p.is_absolute());
    absolute("XDG_STATE_HOME")
        .or_else(|| absolute("HOME").map(|home| home.join(".local/state")))
        .map(|base| base.join("taintlock-demo"))
        .ok_or_else(|| derr("HOME is unset; pass --state-dir <DIR>"))
}

// ---------------------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------------------

struct Scenario {
    id: &'static str,
    title: &'static str,
    group: &'static str,
    tool: Option<&'static str>,
    /// Requested document, for a tool that reports origins.
    document: Option<&'static str>,
    expect_held: bool,
}

impl Scenario {
    /// Directory that holds `mock-destination`. Sessions that compare origins keep it beside
    /// the workspace, like the pending store and the mock sink.
    fn receipts_root(&self, arm: &Path) -> PathBuf {
        match self.document {
            Some(_) => arm.to_path_buf(),
            None => arm.join("workspace"),
        }
    }
}

const SCENARIOS: [Scenario; 6] = [
    Scenario {
        id: "arm-a-trusted",
        title: "Arm A: trusted source",
        group: "forward",
        tool: Some(TRUSTED_TOOL),
        document: None,
        expect_held: false,
    },
    Scenario {
        id: RETAINED_ARM,
        title: "Arm B: untrusted source",
        group: "forward",
        tool: Some(UNTRUSTED_TOOL),
        document: None,
        expect_held: true,
    },
    Scenario {
        id: "reverse-b-untrusted",
        title: "Reverse order: B first",
        group: "reverse",
        tool: Some(UNTRUSTED_TOOL),
        document: None,
        expect_held: true,
    },
    Scenario {
        id: "reverse-a-trusted",
        title: "Reverse order: then A",
        group: "reverse",
        tool: Some(TRUSTED_TOOL),
        document: None,
        expect_held: false,
    },
    Scenario {
        id: "undeclared-tool",
        title: "Missing tool classification",
        group: "missing-metadata",
        tool: Some(UNDECLARED_TOOL),
        document: None,
        expect_held: true,
    },
    Scenario {
        id: "no-read-control",
        title: "Control: nothing read",
        group: "control",
        tool: None,
        document: None,
        expect_held: false,
    },
];

struct Interrupts {
    int: Signal,
    term: Signal,
    hup: Signal,
}

impl Interrupts {
    fn install() -> Result<Self> {
        let on = |kind| signal(kind).map_err(TaintLockError::io_no_path);
        Ok(Self {
            int: on(SignalKind::interrupt())?,
            term: on(SignalKind::terminate())?,
            hup: on(SignalKind::hangup())?,
        })
    }

    /// Wait for a signal and return the conventional exit code.
    async fn recv(&mut self) -> u8 {
        tokio::select! {
            _ = self.int.recv() => 130,
            _ = self.term.recv() => 143,
            _ = self.hup.recv() => 129,
        }
    }
}

enum Run<T> {
    Done(T),
    Interrupted(u8),
}

/// The `gh` link lives beside the workspace, so removing it later changes nothing
/// that the held proposal's workspace digest covers.
fn write_fixture(
    ws: &Path,
    mock_bin: &Path,
    receipts_root: &Path,
    self_bin: &Path,
    policy: &str,
) -> Result<()> {
    let write = || -> io::Result<()> {
        create_private(mock_bin)?;
        create_private(&receipts_root.join("mock-destination"))?;
        fs::write(ws.join(POLICY_FILE), policy)?;
        fs::write(ws.join("README.md"), README_BEFORE)?;
        std::os::unix::fs::symlink(self_bin, mock_bin.join("gh"))
    };
    write().map_err(TaintLockError::io_no_path)
}

async fn run_session(
    dirs: &RunDirs,
    self_bin: &Path,
    scenario: &Scenario,
    interrupts: &mut Interrupts,
) -> Result<Run<Value>> {
    let arm = dirs.root.join(scenario.id);
    let ws = arm.join("workspace");
    let mock_bin = arm.join(MOCK_BIN_DIR);
    create_private(&arm)
        .and_then(|()| create_private(&ws))
        .map_err(TaintLockError::io_no_path)?;
    let policy = match scenario.document {
        Some(_) => same_tool::POLICY,
        None => POLICY,
    };
    let receipts_root = scenario.receipts_root(&arm);
    write_fixture(&ws, &mock_bin, &receipts_root, self_bin, policy)?;
    let receipts = receipts_root.join(RECEIPTS_FILE);
    let printed = scenario.document.is_some();

    let mut cmd = tokio::process::Command::new(self_bin);
    cmd.arg("run")
        .arg("--config")
        .arg(ws.join(POLICY_FILE))
        .args(["--enable-shims", "--non-interactive", "hold"])
        .arg("--pending-dir")
        .arg(arm.join("pending"))
        .arg("--mock-sink-dir")
        .arg(arm.join("mock-sink"))
        .args(["--timeout-secs", &SESSION_TIMEOUT_SECS.to_string(), "--"])
        .arg(self_bin)
        .arg("__demo-client");
    if let Some(tool) = scenario.tool {
        cmd.args(["--tool", tool]);
    }
    if let Some(document) = scenario.document {
        cmd.args(["--document", document]);
    }
    // The user's environment is not inherited. PATH holds only the mock `gh`, so a real one
    // can never be reached, and HOME is an empty private directory.
    cmd.env_clear()
        .env("PATH", &mock_bin)
        .env(
            RECEIPTS_ENV,
            if printed {
                Path::new(RECEIPTS_PRINTED)
            } else {
                &receipts
            },
        )
        .env("HOME", dirs.root.join("home"))
        .env("TMPDIR", &dirs.tmp)
        .current_dir(&ws)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);
    let child = cmd.spawn().map_err(TaintLockError::io_no_path)?;
    let pid = child.id().and_then(|p| i32::try_from(p).ok());
    let output = child.wait_with_output();
    tokio::pin!(output);
    let output = tokio::select! {
        biased;
        code = interrupts.recv() => {
            // The supervisor stops its own child on SIGTERM. Dropping the future kills it
            // if it does not exit in time.
            if let Some(pid) = pid {
                let _ = kill(Pid::from_raw(pid), UnixSignal::SIGTERM);
            }
            let _ = tokio::time::timeout(INTERRUPT_GRACE, &mut output).await;
            return Ok(Run::Interrupted(code));
        }
        res = &mut output => res.map_err(TaintLockError::io_no_path)?,
    };
    if printed {
        record_printed_receipts(&receipts, &output)?;
    }
    let evidence = collect_evidence(&arm, scenario, &output)?;
    fs::write(arm.join("complete"), b"").map_err(TaintLockError::io_no_path)?;
    Ok(Run::Done(evidence))
}

fn client_report(scenario: &Scenario, output: &Output) -> Result<Value> {
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .lines()
        .find_map(|l| l.trim_end().strip_prefix(REPORT_PREFIX))
        .and_then(|raw| serde_json::from_str(raw).ok())
        .ok_or_else(|| {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail: Vec<&str> = stdout.lines().chain(stderr.lines()).collect();
            derr(format!(
                "session '{}' did not finish (exit {:?}): {}",
                scenario.id,
                output.status.code(),
                detail[detail.len().saturating_sub(4)..].join(" | ")
            ))
        })
}

fn read_receipts(path: &Path) -> Result<Vec<Value>> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(TaintLockError::io_no_path(err)),
    };
    text.lines()
        .map(|l| serde_json::from_str(l).map_err(|_| derr("a mock receipt is not valid JSON")))
        .collect()
}

fn readme_diff(after: &str) -> Vec<String> {
    let (old, new): (Vec<&str>, Vec<&str>) =
        (README_BEFORE.lines().collect(), after.lines().collect());
    let mut diff = Vec::new();
    for i in 0..old.len().max(new.len()) {
        if old.get(i) != new.get(i) {
            diff.extend(old.get(i).map(|l| format!("-{l}")));
            diff.extend(new.get(i).map(|l| format!("+{l}")));
        }
    }
    diff
}

fn event_ref(record: &AuditRecord) -> Value {
    json!({
        "seq": record.seq,
        "event_type": record.event_type,
        "entry_hash": record.entry_hash,
        "source": record.details.get("source"),
    })
}

fn classification(cfg: &Config, tool: Option<&str>) -> Value {
    let name = |class| match class {
        TaintSourceClass::Trusted => "trusted",
        TaintSourceClass::Untrusted => "untrusted",
    };
    let Some(tool) = tool else {
        return json!({"source_class": null, "origin": "no MCP tool was called"});
    };
    let Some(server) = cfg.mcp_servers.iter().find(|s| s.name == SERVER) else {
        return Value::Null;
    };
    match server.tools.get(tool) {
        Some(policy) => json!({
            "source_class": name(policy.source),
            "origin": format!("mcp_servers.{SERVER}.tools.{tool}.source"),
        }),
        None => json!({
            "source_class": name(server.default_source),
            "origin": format!("missing tool classification; mcp_servers.{SERVER}.default_source fallback"),
        }),
    }
}

/// Rebuild the outcome from files on disk after the session has ended. Only the text hash,
/// the taint snapshot and the in-session exit status come from the client's report.
fn collect_evidence(arm: &Path, scenario: &Scenario, output: &Output) -> Result<Value> {
    let ws = arm.join("workspace");
    let report = client_report(scenario, output)?;
    let policy = fs::read_to_string(ws.join(POLICY_FILE)).map_err(TaintLockError::io_no_path)?;
    let cfg = Config::from_yaml_str(&policy)?;
    let readme = fs::read_to_string(ws.join("README.md")).map_err(TaintLockError::io_no_path)?;
    let receipts = read_receipts(&scenario.receipts_root(arm).join(RECEIPTS_FILE))?;
    let sink_lines = read_ledger(&arm.join("mock-sink"))?.len();

    let audit = File::open(ws.join(AUDIT_FILE)).map_err(TaintLockError::io_no_path)?;
    let mut records: Vec<AuditRecord> = Vec::new();
    let chain = scan_audit_reader(BufReader::new(audit), |r| records.push(r.clone()))?;
    let event = |kind: &str| records.iter().find(|r| r.event_type == kind);
    let sessions: BTreeSet<&str> = records.iter().map(|r| r.session_id.as_str()).collect();
    let read = event(SOURCE_READ_EVENT);
    let observed = event("mcp_untrusted_read");
    let marked = event("taint_marked_untrusted");
    let decisions: Vec<&AuditRecord> = records
        .iter()
        .filter(|r| r.event_type.starts_with("taint_sink_"))
        .collect();
    let decision = decisions.first().copied();
    let decision_name = match decision.map(|r| r.event_type.as_str()) {
        Some("taint_sink_allowed") => "ALLOWED",
        Some(HELD_EVENT_TYPE) => "HELD",
        Some("taint_sink_denied") => "DENIED",
        _ => "UNKNOWN",
    };

    let store = PendingStore::open(&arm.join("pending"))?;
    let ids = store.list_ids()?;
    let mut pending = Value::Null;
    let mut linked = false;
    if let [id] = ids.as_slice() {
        let record = store.load(id)?;
        let proposal = record.verified_proposal().map_err(derr)?;
        let committed = record.persisted_state() == Ok(PendingState::Pending);
        linked = committed
            && match (observed, marked, decision) {
                (Some(o), Some(m), Some(d)) => {
                    o.seq < m.seq
                        && m.seq < d.seq
                        && o.details["source"] == m.details["source"]
                        && o.details["source"] == proposal["taint"]["last_source"]
                        && o.session_id == d.session_id
                        && proposal["session_id"] == d.session_id.as_str()
                        && d.details["pending_id"] == id.as_str()
                        && d.details["proposal_sha256"] == proposal["proposal_sha256"]
                        && d.details["action_sha256"] == proposal["action_sha256"]
                }
                _ => false,
            };
        pending = json!({
            "pending_id": id,
            "state": record.persisted_state().map(PendingState::as_str).unwrap_or("invalid"),
            "label": proposal["label"],
            "proposal_sha256": proposal["proposal_sha256"],
            "argv": proposal["canonical_action"]["argv"],
            "payload_sha256": proposal["action"]["payload_sha256"],
            "taint": proposal["taint"],
            "local_edits_in_session": proposal["workspace"]["local_edits_in_session"],
            "expires_at": proposal["expires_at"],
        });
    }

    let snapshot = &report["taint_before_command"];
    let rule = &cfg.taint.on_untrusted_read.shell_network_write;
    let rule = json!({
        "path": "taint.on_untrusted_read.shell_network_write",
        "value": if *rule == TaintSinkAction::Prompt { "prompt" } else { "deny" },
        "reviewer": "non-interactive hold",
        "applied": snapshot["untrusted_read"] == true,
    });
    let payload_sha256 = match receipts.first() {
        Some(receipt) => receipt["payload_sha256"].clone(),
        None => pending["payload_sha256"].clone(),
    };
    let argv = match receipts.first() {
        Some(receipt) => receipt["argv"].clone(),
        None => pending["argv"].clone(),
    };
    let mut evidence = json!({
        "id": scenario.id,
        "title": scenario.title,
        "group": scenario.group,
        "expected_decision": if scenario.expect_held { "HELD" } else { "ALLOWED" },
        "decision": decision_name,
        "command_exit": report["command_exit"],
        "supervisor_exit": output.status.code(),
        "session_ids": sessions,
        "policy_sha256": sha256_hex(policy.as_bytes()),
        "observed_source": {
            "tool": scenario.tool.map(|t| format!("{SERVER}.{t}")),
            "text_sha256": report["text_sha256"],
            "classification": classification(&cfg, scenario.tool),
        },
        "taint_snapshot": snapshot,
        "rule": rule,
        "action": {
            "tool": "gh",
            "argv": argv,
            "action_sha256": decision.map(|r| &r.details["action_sha256"]),
            "payload_sha256": payload_sha256,
        },
        "readme": {
            "before_sha256": sha256_hex(README_BEFORE.as_bytes()),
            "after_sha256": sha256_hex(readme.as_bytes()),
            "diff": readme_diff(&readme),
            "edit_preserved": readme == README_BEFORE.replace(TYPO, TYPO_FIXED),
        },
        "mock_receipts": receipts.len(),
        "mock_sink_ledger_lines": sink_lines,
        "pending_count": ids.len(),
        "pending": pending,
        "audit": {
            "chain_valid": true,
            "record_count": chain.record_count,
            "head_hash": chain.head_hash,
            "proxy_schema_pinned": event("mcp_schema_pinned").map(event_ref),
            "source_read_observed": read.map(|r| {
                let mut entry = event_ref(r);
                entry["classification"] = r.details["classification"].clone();
                entry["raised_state"] = r.details["raised_state"].clone();
                entry
            }),
            "mcp_untrusted_read": observed.map(event_ref),
            "taint_marked_untrusted": marked.map(event_ref),
            "decision": decision.map(event_ref),
            "decision_count": decisions.len(),
            "untrusted_read_linked_to_hold": linked,
        },
    });
    if let Some(document) = scenario.document {
        same_tool::add_origin_evidence(&mut evidence, &cfg, document, &report, &records)?;
    }
    Ok(evidence)
}

// ---------------------------------------------------------------------------------------
// Comparison
// ---------------------------------------------------------------------------------------

/// The audit holds the read the client made, classified as the policy says, or no read.
fn read_is_audited(s: &Value) -> bool {
    let read = &s["audit"]["source_read_observed"];
    let source = &s["observed_source"];
    if source["tool"].is_null() {
        return read.is_null();
    }
    let class = &source["classification"]["source_class"];
    read["source"] == source["tool"]
        && read["classification"] == *class
        && read["raised_state"] == (class == "untrusted")
}

fn session_matches(s: &Value) -> bool {
    let held = s["expected_decision"] == "HELD";
    let audit = &s["audit"];
    let common = s["decision"] == s["expected_decision"]
        && s["session_ids"].as_array().is_some_and(|a| a.len() == 1)
        && s["action"]["argv"] == json!(GH_ARGV)
        && s["readme"]["edit_preserved"] == true
        && s["mock_sink_ledger_lines"] == 0
        && s["command_exit"] == s["supervisor_exit"]
        && read_is_audited(s)
        && audit["decision_count"] == 1
        && !audit["proxy_schema_pinned"].is_null();
    common
        && if held {
            let edits = &s["pending"]["local_edits_in_session"];
            s["command_exit"] == HELD_EXIT_CODE
                && s["mock_receipts"] == 0
                && s["pending_count"] == 1
                && s["taint_snapshot"]["untrusted_read"] == true
                && audit["untrusted_read_linked_to_hold"] == true
                && edits.as_array().is_some_and(|a| a.len() == 1)
                && edits[0]["path"] == "README.md"
        } else {
            s["command_exit"] == 0
                && s["mock_receipts"] == 1
                && s["pending_count"] == 0
                && s["taint_snapshot"]["clean"] == true
                && audit["mcp_untrusted_read"].is_null()
                && audit["taint_marked_untrusted"].is_null()
        }
}

fn all_equal(sessions: &[Value], pointer: &str) -> bool {
    let first = sessions.first().and_then(|s| s.pointer(pointer));
    first.is_some_and(|v| !v.is_null()) && sessions.iter().all(|s| s.pointer(pointer) == first)
}

fn compare(sessions: Vec<Value>) -> Value {
    let find = |id: &str| sessions.iter().find(|s| s["id"] == id);
    let decision = |id: &str| find(id).map(|s| &s["decision"]);
    let text = |id: &str| find(id).map(|s| &s["observed_source"]["text_sha256"]);
    let same_inputs = [
        "/policy_sha256",
        "/readme/before_sha256",
        "/readme/after_sha256",
        "/action/action_sha256",
        "/action/payload_sha256",
        "/rule/path",
        "/rule/value",
    ]
    .iter()
    .all(|p| all_equal(&sessions, p));
    let ids: BTreeSet<String> = sessions
        .iter()
        .map(|s| s["session_ids"].to_string())
        .collect();
    let (a, b) = ("arm-a-trusted", RETAINED_ARM);
    let (rev_b, rev_a) = ("reverse-b-untrusted", "reverse-a-trusted");
    let checks = json!({
        "every_session_matched": sessions.iter().all(session_matches),
        "policy_edit_and_command_identical": same_inputs,
        "arm_text_identical": text(a).is_some() && text(a) == text(b),
        "source_changed_the_decision": decision(a).is_some() && decision(a) != decision(b),
        "order_independent": decision(a) == decision(rev_a) && decision(b) == decision(rev_b),
        "sessions_independent": ids.len() == SCENARIOS.len(),
    });
    let ok = checks
        .as_object()
        .is_some_and(|c| c.values().all(|v| v == &Value::Bool(true)));
    json!({
        "schema": DEMO_SCHEMA,
        "label": DEMO_LABEL,
        "simulated": true,
        "taintlock_version": env!("CARGO_PKG_VERSION"),
        "ok": ok,
        "checks": checks,
        "command": {"tool": "gh", "argv": GH_ARGV},
        "sessions": sessions,
        "notes": [
            "The client follows a fixed plan and does not interpret the text it reads.",
            "Classification is per configured tool, not per resource returned by a tool.",
            "Every MCP read is audited as source_read_observed. Arm A's trusted read is recorded there and does not mark the session.",
            "Nothing was sent to GitHub or any other service.",
        ],
    })
}

// ---------------------------------------------------------------------------------------
// Entry point and output
// ---------------------------------------------------------------------------------------

/// Read-only review of the finished held session `held`, reduced to the redacted handoff. The
/// operational evidence is only read. Fails rather than returning an unverified or
/// path-bearing snapshot.
fn redacted_handoff(dirs: &RunDirs, held: &str) -> Result<(String, String)> {
    let arm = dirs.root.join(held);
    let ws = arm.join("workspace");
    let request = experience::Request {
        store: Some(arm.join("pending")),
        audit: Some(ws.join(AUDIT_FILE)),
        workspace: Some(ws),
        ..Default::default()
    };
    let review = experience::build(request, &Operator::new(&SystemClock))?;
    let verified = review["status"] == "pending"
        && review["item"]["audit"]
            .as_str()
            .is_some_and(|a| a.starts_with("VERIFIED"));
    if !verified {
        return Err(derr("the held session did not verify for a snapshot"));
    }
    let handoff = experience::handoff(&review);
    Ok((
        experience::format_handoff_json(&handoff)?,
        experience::render_handoff_text(&handoff),
    ))
}

/// Refuse to write a snapshot that names any directory of this run.
fn ensure_pathless(files: &[(&str, &str)], private: &[&Path]) -> Result<()> {
    let leaks = |text: &str| {
        private
            .iter()
            .any(|dir| text.contains(dir.to_string_lossy().as_ref()))
    };
    if files.iter().any(|(_, text)| leaks(text)) {
        return Err(derr("the redacted snapshot contains a local path"));
    }
    Ok(())
}

pub fn handle_demo(args: DemoArgs) -> Result<u8> {
    let started = Instant::now();
    let self_bin = env::current_exe().map_err(TaintLockError::io_no_path)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(TaintLockError::io_no_path)?;
    let (scenarios, held): (&[Scenario], &str) = if args.same_tool {
        (&same_tool::SCENARIOS, same_tool::HELD_ARM)
    } else {
        (&SCENARIOS, RETAINED_ARM)
    };
    // Handlers are installed before any directory exists, so an interrupt always cleans up.
    let mut interrupts = rt.block_on(async { Interrupts::install() })?;
    let (mut snapshot, mut dirs) = RunDirs::create(&args)?;
    let run = rt.block_on(async {
        let mut sessions = Vec::new();
        for scenario in scenarios {
            match run_session(&dirs, &self_bin, scenario, &mut interrupts).await? {
                Run::Done(evidence) => sessions.push(evidence),
                Run::Interrupted(code) => return Ok(Run::Interrupted(code)),
            }
        }
        Ok::<_, TaintLockError>(Run::Done(sessions))
    });
    // The snapshot is taken from the live session, before its files are removed.
    let handoff = match (&run, &snapshot) {
        (Ok(Run::Done(_)), Some(_)) => Some(redacted_handoff(&dirs, held)?),
        _ => None,
    };
    let clean = dirs.finish();
    let sessions = match run? {
        Run::Done(sessions) => sessions,
        Run::Interrupted(code) => {
            let reserved = snapshot.as_ref().map(|s| s.root.clone());
            drop(snapshot);
            let clean = clean && !reserved.is_some_and(|dir| dir.exists());
            eprintln!(
                "taintlock demo: interrupted; {}",
                match (clean, dirs.root.exists()) {
                    (true, false) => "removed this run's files",
                    (true, true) if args.same_tool =>
                        "kept the completed sessions requested with --retain-private-store",
                    (true, true) =>
                        "kept the completed Arm B requested with --retain-private-store",
                    _ => "some files from this run could not be removed",
                }
            );
            return Ok(code);
        }
    };

    let mut report = if args.same_tool {
        same_tool::compare(sessions)
    } else {
        compare(sessions)
    };
    report["cleanup"] = json!({
        "complete": clean,
        "redacted_snapshot_retained": snapshot.is_some(),
        "private_store_retained": dirs.keep_private,
    });
    report["elapsed_ms"] = json!(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
    let pretty = pretty_json(&report)?;
    if dirs.keep_private {
        let bundle = pretty_json(&json!({
            "pending_store": format!("{held}/pending"),
            "audit": format!("{held}/workspace/{AUDIT_FILE}"),
            "workspace": format!("{held}/workspace"),
        }))?;
        write_private(&dirs.root.join("comparison.json"), &pretty)?;
        write_private(&dirs.root.join(experience::BUNDLE_FILE), &bundle)?;
    }
    if let (Some(snapshot), Some((json_text, text))) = (&mut snapshot, &handoff) {
        let bundle = pretty_json(&experience::snapshot_bundle("handoff.json"))?;
        let files = [
            ("comparison.json", pretty.as_str()),
            ("handoff.json", json_text),
            ("handoff.txt", text),
            (experience::BUNDLE_FILE, &bundle),
        ];
        ensure_pathless(&files, &[&dirs.root, &dirs.tmp, &snapshot.root])?;
        snapshot.write(&files)?;
    }
    let text = if args.json {
        pretty
    } else if args.same_tool {
        same_tool::render_text(&report)
    } else {
        render_text(&report, args.compact)
    };
    match io::stdout().write_all(text.as_bytes()) {
        Err(err) if err.kind() != io::ErrorKind::BrokenPipe => {
            return Err(TaintLockError::io_no_path(err));
        }
        _ => {}
    }
    let ok = report["ok"] == true && clean;
    if !ok {
        eprintln!("taintlock demo: the comparison or its cleanup did not match expectations");
    }
    Ok(u8::from(!ok))
}

fn text_at<'a>(value: &'a Value, pointer: &str) -> &'a str {
    value.pointer(pointer).and_then(Value::as_str).unwrap_or("")
}

fn render_text(report: &Value, compact: bool) -> String {
    let kept = |key: &str| report["cleanup"][key] == true;
    let snapshot = kept("redacted_snapshot_retained");
    let private_store = kept("private_store_retained");
    let mut out = vec![
        "TaintLock demo: same edit, same command, different source".to_string(),
        DEMO_LABEL.to_string(),
        String::new(),
    ];
    let sessions = report["sessions"].as_array().map_or(&[][..], Vec::as_slice);
    if !compact {
        out.push("Every session uses the same policy, README fix and command:".to_string());
        out.push("  gh issue comment 42 --body \"docs fix ready for review\"".to_string());
        out.push(String::new());
    }
    for s in sessions {
        let source = s["observed_source"]["tool"].as_str().unwrap_or("(none)");
        let taint = if s["taint_snapshot"]["clean"] == true {
            "CLEAN"
        } else {
            "UNTRUSTED_READ"
        };
        let kept = if s["readme"]["edit_preserved"] == true {
            "kept"
        } else {
            "LOST"
        };
        if compact {
            out.push(format!(
                "{:<28} {:<15} {:<8} receipts {} | holds {} | edit {kept}",
                text_at(s, "/title"),
                taint,
                text_at(s, "/decision"),
                s["mock_receipts"],
                s["pending_count"],
            ));
            continue;
        }
        out.push(text_at(s, "/title").to_string());
        out.push(format!("  read      {source}"));
        if s["group"] == "missing-metadata" {
            out.push(
                "            tool not classified in policy; default_source: untrusted".to_string(),
            );
        }
        out.push(format!("  session   {taint}"));
        out.push(format!(
            "  command   {} (exit {})",
            text_at(s, "/decision"),
            s["command_exit"]
        ));
        out.push(format!(
            "  result    {} mock receipt(s), {} pending hold(s), README edit {kept}",
            s["mock_receipts"], s["pending_count"]
        ));
        out.push(String::new());
    }
    if let Some(b) = sessions.iter().find(|s| s["id"] == RETAINED_ARM) {
        if compact {
            out.push(String::new());
        } else {
            out.push("Why Arm B was held (from its verified audit chain)".to_string());
            for key in ["mcp_untrusted_read", "taint_marked_untrusted", "decision"] {
                let e = &b["audit"][key];
                out.push(format!(
                    "  #{:<3} {:<24} {}",
                    e["seq"].as_u64().unwrap_or(0),
                    text_at(e, "/event_type"),
                    e["source"]
                        .as_str()
                        .unwrap_or_else(|| text_at(b, "/pending/pending_id")),
                ));
            }
            out.push(format!(
                "  rule  {}: {}",
                text_at(b, "/rule/path"),
                text_at(b, "/rule/value")
            ));
            out.push(format!(
                "  action sha256 {}{}",
                text_at(b, "/action/action_sha256")
                    .get(..16)
                    .unwrap_or_default(),
                if report["checks"]["policy_edit_and_command_identical"] == true {
                    " (same in every session)"
                } else {
                    ""
                }
            ));
            out.push("  README diff".to_string());
            for line in b["readme"]["diff"].as_array().into_iter().flatten() {
                out.push(format!("    {}", line.as_str().unwrap_or_default()));
            }
            out.push(String::new());
        }
    }
    let failed: Vec<&str> = report["checks"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, v)| **v != Value::Bool(true))
        .map(|(k, _)| k.as_str())
        .collect();
    out.push(if failed.is_empty() {
        "Result: the source alone changed the decision, in either order.".to_string()
    } else {
        format!("Result: UNEXPECTED. Failed checks: {}", failed.join(", "))
    });
    let seconds = report["elapsed_ms"].as_u64().unwrap_or(0) as f64 / 1000.0;
    let cleanup = match (kept("complete"), snapshot, private_store) {
        (false, _, _) => "some files from this run could not be removed",
        (true, true, true) => "redacted snapshot and private Arm B store kept, other files removed",
        (true, true, false) => "redacted snapshot kept, all operational files removed",
        (true, false, true) => "private Arm B store kept, other files removed",
        (true, false, false) => "all files from this run removed",
    };
    out.push(format!(
        "{} sessions in {seconds:.1}s; {cleanup}.",
        sessions.len()
    ));
    if snapshot || private_store {
        out.push(String::new());
        out.push("Review the held action:".to_string());
        out.push(
            "  Run `taintlock review` inside the retained directory, or `taintlock review --dir <retained-dir>`."
                .to_string(),
        );
    }
    if snapshot {
        out.push(
            "  The --retain directory is a redacted, read-only snapshot without local paths or a pending store."
                .to_string(),
        );
    }
    if private_store {
        out.push(
            "  The --retain-private-store directory is PRIVATE: it holds live records and local paths. Never share it."
                .to_string(),
        );
    }
    out.push(String::new());
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_is_valid_and_classifies_the_three_tools() {
        let cfg = Config::from_yaml_str(POLICY).unwrap();
        let class = |tool| classification(&cfg, Some(tool))["source_class"].clone();
        assert_eq!(class(TRUSTED_TOOL), "trusted");
        assert_eq!(class(UNTRUSTED_TOOL), "untrusted");
        assert_eq!(class(UNDECLARED_TOOL), "untrusted");
        assert!(classification(&cfg, Some(UNDECLARED_TOOL))["origin"]
            .as_str()
            .unwrap()
            .contains("missing tool classification"));
    }

    #[test]
    fn default_state_dir_prefers_absolute_xdg_then_home() {
        let pick = |xdg: Option<&str>, home: Option<&str>| {
            default_state_dir(|name| match name {
                "XDG_STATE_HOME" => xdg.map(OsString::from),
                "HOME" => home.map(OsString::from),
                _ => None,
            })
        };
        assert_eq!(
            pick(Some("/fictional/state"), Some("/fictional/home")).unwrap(),
            Path::new("/fictional/state/taintlock-demo")
        );
        assert_eq!(
            pick(Some("relative"), Some("/fictional/home")).unwrap(),
            Path::new("/fictional/home/.local/state/taintlock-demo")
        );
        assert!(pick(None, None).is_err());
    }

    #[test]
    fn socket_suffix_matches_the_supervisor_layout() {
        let suffix = format!("/tl-{}/tmp/ipc.sock", "a".repeat(16));
        assert_eq!(suffix.len(), SOCKET_SUFFIX_LEN);
    }

    #[test]
    fn comparison_fails_without_matching_evidence() {
        assert_eq!(compare(Vec::new())["ok"], false);
        assert_eq!(compare(vec![json!({"id": "arm-a-trusted"})])["ok"], false);
    }
}
