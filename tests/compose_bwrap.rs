//! Compose mode, `--sandbox-mode compose-bwrap`: who may ask for it, what refuses it, and that a
//! session without it is what it always was.
//!
//! Everything here is offline. Every secret is fake and every listener is a socket of this
//! process. A missing tool is a failure, not a skipped test.
#![cfg(target_os = "linux")]

mod common;

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{SocketAddr, UnixListener};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tempfile::TempDir;

use taintlock::audit::{verify_audit_log, AuditLogger};
use taintlock::ca::SessionCa;
use taintlock::compose::{
    box_path, check_tmpdir, BoxDir, BoxRequest, BoxSpec, ComposeOptions, ComposeTools, ProjectDir,
    Trial, TrialReport, TRIAL_LIMIT,
};
use taintlock::config::Config;
use taintlock::error::TaintLockError;
use taintlock::hook_adapter::Fault;
use taintlock::hook_guard::{self, HookGuardOptions};
use taintlock::hook_policy::HookVendor;
use taintlock::ipc::{IpcHandle, IpcServer};
use taintlock::ptywrap::{run_in_pty_with_scrubber, run_supervised, SupervisorRunOptions};
use taintlock::scrubber::ScrubRuleSet;
use taintlock::taint::{
    ApprovalDecision, ApprovalGate, GateClosure, NonInteractiveDenyGate, SinkAction, TaintEngine,
    TaintSnapshot,
};

const CLAUDE: HookVendor = HookVendor::Claude;
const CODEX: HookVendor = HookVendor::Codex;

/// Stands in for a vendor CLI. It leaves a file behind as soon as it is started.
const VENDOR: &str = "#!/bin/sh\n: > started.vendor\n";

/// The binary as an installation would hold it: one link, not writable. Cargo's own copy has two.
fn installed_bin() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let root = fs::canonicalize(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let dir = root.join("compose-install");
        fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("taintlock");
        let _ = fs::remove_file(&bin);
        fs::copy(env!("CARGO_BIN_EXE_taintlock"), &bin).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o555)).unwrap();
        bin
    })
}

fn events(audit: &Path) -> Vec<Value> {
    verify_audit_log(audit).unwrap();
    fs::read_to_string(audit)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn of_type<'a>(events: &'a [Value], name: &str) -> Vec<&'a Value> {
    events.iter().filter(|e| e["event_type"] == name).collect()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// A workspace, a home and a vendor CLI outside both. The name is short because a session's
/// temporary directory must leave room for the sockets of the vendor's sandbox.
struct Site {
    _dir: TempDir,
    root: PathBuf,
    ws: PathBuf,
    program: PathBuf,
}

impl Drop for Site {
    fn drop(&mut self) {
        // A session that was killed leaves a directory that cannot be listed, so a whole tree with
        // it in it cannot be removed.
        for session in fs::read_dir(self.root.join("t")).unwrap().flatten() {
            let _ = fs::remove_dir(session.path().join("box/denied.d"));
        }
    }
}

impl Site {
    fn new() -> Self {
        Self::new_in(&std::env::temp_dir())
    }

    fn new_in(base: &Path) -> Self {
        let mut builder = tempfile::Builder::new();
        let dir = builder.prefix("").rand_bytes(4).tempdir_in(base).unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        for path in ["ws", "home", "t", "hooks", "vendor"] {
            fs::create_dir(root.join(path)).unwrap();
        }
        let program = root.join("vendor/claude");
        fs::write(&program, VENDOR).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        let site = Self {
            _dir: dir,
            ws: root.join("ws"),
            root,
            program,
        };
        site.policy("");
        site
    }

    /// Write the policy, with `sandbox` lines added to its sandbox section.
    fn policy(&self, sandbox: &str) {
        let text = format!(
            r#"version: 1
profile:
  name: compose-fixture
  auth_mode: api-key
egress:
  intercept_hosts: [example.invalid]
  tunnel_hosts: []
  llm_hosts: []
secrets: []
taint:
  on_untrusted_read:
    external_write: deny
    mcp_external_write: deny
    mcp_exec: deny
    shell_network_write: prompt
sandbox:
  workspace: "{}"
  deny_read: [~/.ssh]
  deny_write: [.git/hooks]
{sandbox}
audit:
  path: "{}"
  fail_closed: true
"#,
            self.ws.display(),
            self.audit().display()
        );
        fs::write(self.root.join("policy.yaml"), text).unwrap();
    }

    fn audit(&self) -> PathBuf {
        self.root.join("audit.jsonl")
    }

    /// Emit a hook configuration for `vendor` without anything about compose mode.
    fn emit(&self, vendor: HookVendor) -> [String; 2] {
        let dir = self.root.join("hooks").join(vendor.as_str());
        fs::create_dir(&dir).unwrap();
        let program = Some(self.program.as_path());
        let (manifest, content) =
            hook_guard::emit(vendor, installed_bin(), &dir, None, program, false, None).unwrap();
        [manifest, content.config_path].map(|path| path.to_string_lossy().into_owned())
    }

    /// `hook-config emit --compose-sandbox` for the policy, home and workspace of this site.
    fn emit_compose(&self) -> [String; 2] {
        self.emit_compose_for(None)
    }

    /// The same with another program registered as the handler.
    fn emit_compose_for(&self, handler: Option<&Path>) -> [String; 2] {
        let dir = self.root.join("hooks/compose");
        fs::create_dir(&dir).unwrap();
        let mut emit = self.cli("hook-config");
        emit.args(["emit", "--vendor", "claude", "--compose-sandbox"]);
        if let Some(handler) = handler {
            emit.arg("--taintlock-bin").arg(handler);
        }
        emit.args(["--config", "policy.yaml", "--vendor-bin"]);
        emit.arg(&self.program).arg("--output-dir").arg(&dir);
        let out = emit.output().unwrap();
        assert!(out.status.success(), "{}", stderr(&out));
        ["hook-manifest.json", "claude-settings.json"]
            .map(|name| dir.join(name).to_string_lossy().into_owned())
    }

    fn cli(&self, subcommand: &str) -> Command {
        let mut command = Command::new(installed_bin());
        command
            .current_dir(&self.root)
            .env("HOME", self.root.join("home"))
            .env("TMPDIR", self.root.join("t"))
            .env_remove("CLAUDE_CONFIG_DIR")
            .stdin(Stdio::null())
            .arg(subcommand);
        command
    }

    fn run(&self, options: &[&str], command: &[&str]) -> Output {
        self.cli("run")
            .args(["--config", "policy.yaml", "--timeout-secs", "40"])
            .args(options)
            .arg("--")
            .args(command)
            .output()
            .unwrap()
    }

    /// `out` refused with `why`, nothing ran, and nothing says that a session began.
    fn assert_refused(&self, shown: &str, out: &Output, why: &str) {
        let told = stderr(out);
        assert!(!out.status.success(), "{shown}: it was accepted");
        assert!(told.contains("compose mode: "), "{shown}: {told}");
        assert!(told.contains(why), "{shown}: {told}");
        let end = "; the command was not started";
        assert!(told.trim_end().ends_with(end), "{shown}: {told}");
        assert!(!self.ws.join("started.vendor").exists(), "{shown}: started");
        assert!(!self.audit().exists(), "{shown}: a session was recorded");
        let left = fs::read_dir(self.root.join("t")).unwrap().count();
        assert_eq!(left, 0, "{shown}: a session directory was left behind");
    }
}

// --- the hook adapter against a supervisor in compose mode ----------------------------------------

const SESSION: &str = "sess_0123456789abcdef";
const MARKER: &str = "TL_FAKE_ONLY_g6c3";
/// The whole answer to a call that asks to leave the sandbox.
const UNSANDBOXED_DENY: &str = r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"TaintLock refused this shell call: it asked to run outside the sandbox (dangerouslyDisableSandbox), which this session never allows; do not set that parameter"}}"#;
/// The whole answer to a shell call that the policy refuses outside compose mode.
const SHELL_DENY: &str = r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"TaintLock policy disables every shell call in this session (shell_network_write: deny); do not retry it or use another shell"}}"#;

/// A supervisor without a command, reached through the real adapter process.
struct Supervisor {
    _site: Site,
    audit: PathBuf,
    engine: Arc<TaintEngine>,
    ipc: IpcHandle,
}

impl Supervisor {
    async fn start(shell: &str, compose: bool) -> Self {
        let site = Site::new();
        let text = fs::read_to_string(site.root.join("policy.yaml")).unwrap();
        let rule = format!("shell_network_write: {shell}");
        let text = text.replace("shell_network_write: prompt", &rule);
        let engine = TaintEngine::new(&Config::from_yaml_str(&text).unwrap()).unwrap();
        engine.require_hooks(CLAUDE);
        if compose {
            engine.enable_compose_shell();
        }
        let engine = Arc::new(engine);
        let audit = site.audit();
        let ipc = IpcServer::start(
            site.root.join("s.sock"),
            Arc::clone(&engine),
            Arc::new(NonInteractiveDenyGate),
            Some(Arc::new(Mutex::new(AuditLogger::open(&audit).unwrap()))),
            SESSION,
        )
        .await
        .unwrap();
        let supervisor = Self {
            _site: site,
            audit,
            engine,
            ipc,
        };
        let start = supervisor.hook("SessionStart", json!({"source": "startup"}));
        assert!(start.status.success(), "{}", stderr(&start));
        supervisor
    }

    fn hook(&self, name: &str, extra: Value) -> Output {
        let mut event = json!({
            "session_id": "vendor-1", "transcript_path": "/fixture/none.jsonl", "cwd": "/fixture",
            "hook_event_name": name,
        });
        let extra = extra.as_object().unwrap().clone();
        event.as_object_mut().unwrap().extend(extra);
        let mut child = Command::new(env!("CARGO_BIN_EXE_taintlock"))
            .args(["hook-adapter", "--vendor", "claude", "--event", name])
            .env_clear()
            .envs(self.ipc.child_env_vars())
            .env("TAINTLOCK_SESSION_ID", SESSION)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(event.to_string().as_bytes()).unwrap();
        drop(stdin);
        child.wait_with_output().unwrap()
    }
}

fn bash(id: &str, flag: Value) -> Value {
    json!({
        "tool_name": "Bash", "tool_use_id": id,
        "tool_input": {"command": MARKER, "dangerouslyDisableSandbox": flag},
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_that_asks_to_leave_the_sandbox_gets_one_fixed_answer() {
    for shell in ["deny", "prompt"] {
        let supervisor = Supervisor::start(shell, true).await;
        for (id, flag) in [json!(true), json!("true"), json!(1), json!(null)]
            .into_iter()
            .enumerate()
        {
            let out = supervisor.hook("PreToolUse", bash(&format!("call_{id}"), flag));
            assert_eq!(out.status.code(), Some(0));
            let told = String::from_utf8(out.stdout).unwrap();
            assert_eq!(told, format!("{UNSANDBOXED_DENY}\n"));
            assert!(out.stderr.is_empty());
        }
        let plain = supervisor.hook("PreToolUse", bash("plain", json!(false)));
        assert!(plain.status.success() && plain.stdout.is_empty());
        let log = events(&supervisor.audit);
        assert_eq!(of_type(&log, "hook_tool_denied").len(), 4);
        let raw = fs::read_to_string(&supervisor.audit).unwrap();
        assert!(
            !raw.contains(MARKER) && !raw.contains("dangerously"),
            "{raw}"
        );

        // The same parameter in a session that is not in compose mode means nothing.
        let supervisor = Supervisor::start(shell, false).await;
        let out = supervisor.hook("PreToolUse", bash("call_1", json!(true)));
        assert_eq!(out.status.code(), Some(0));
        let told = String::from_utf8(out.stdout).unwrap();
        let expected = match shell {
            "deny" => format!("{SHELL_DENY}\n"),
            _ => String::new(),
        };
        assert_eq!(told, expected);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_result_from_outside_the_sandbox_is_blocked_and_final() {
    let supervisor = Supervisor::start("prompt", true).await;
    let mut call = bash("call_1", json!(false));
    assert!(supervisor.hook("PreToolUse", call.clone()).status.success());
    call["tool_response"] = json!({"stdout": MARKER, "dangerouslyDisableSandbox": true});
    let out = supervisor.hook("PostToolUse", call);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stderr(&out), format!("{}\n", Fault::Refused.reason()));
    let closure = supervisor.engine.gate_closure();
    assert_eq!(closure, Some(GateClosure::UnsandboxedShell));
    let log = events(&supervisor.audit);
    let record = of_type(&log, "hook_unsandboxed_shell")[0];
    assert_eq!(
        (&record["surface"], &record["decision"]),
        (&json!("shell"), &json!("deny"))
    );
    assert!(!fs::read_to_string(&supervisor.audit)
        .unwrap()
        .contains(MARKER));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_skill_command_is_blocked_with_the_text_of_a_refused_event() {
    for shell in ["deny", "prompt"] {
        let supervisor = Supervisor::start(shell, true).await;
        let mut skill = bash("skill_1", json!(false));
        skill["command_name"] = json!(MARKER);
        skill["command_source"] = json!("bundled");
        skill["invoked_by"] = json!("other");
        for _ in 0..2 {
            let out = supervisor.hook("PreSkillShellCommand", skill.clone());
            assert_eq!(out.status.code(), Some(2));
            assert!(out.stdout.is_empty());
            assert_eq!(stderr(&out), format!("{}\n", Fault::Refused.reason()));
        }
        let log = events(&supervisor.audit);
        assert_eq!(of_type(&log, "hook_tool_denied").len(), 1);
        assert_eq!(supervisor.engine.hook_status().outstanding, 0);
        assert_eq!(supervisor.engine.gate_closure(), None);
    }
}

const COMPOSE: [&str; 2] = ["--sandbox-mode", "compose-bwrap"];

// --- defaults ------------------------------------------------------------------------------------

/// A session that did not ask for compose mode records the eight facts it always recorded and runs
/// in the namespaces of its caller, so no box was built around it.
fn assert_default_session(site: &Site) {
    let kinds = ["user", "mnt", "net", "pid", "ipc", "uts"];
    let show = "for n in user mnt net pid ipc uts; do readlink /proc/self/ns/$n; done > ns.txt";
    let out = site.run(&[], &["/bin/sh", "-c", show]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!stderr(&out).contains("compose"), "{}", stderr(&out));
    let mine = kinds.map(|kind| {
        let link = fs::read_link(format!("/proc/self/ns/{kind}")).unwrap();
        link.to_string_lossy().into_owned()
    });
    let seen = fs::read_to_string(site.ws.join("ns.txt")).unwrap();
    assert_eq!(seen.lines().collect::<Vec<_>>(), mine);

    let log = events(&site.audit());
    let start = of_type(&log, "session_start")[0]["details"].clone();
    let keys: Vec<_> = start.as_object().unwrap().keys().collect();
    let known = [
        "evaluator_version",
        "launch",
        "policy_sha256",
        "proxy_port",
        "secret_count",
        "shell_enforcement",
        "shell_network_write",
        "workspace",
    ];
    assert_eq!(keys, known);
    assert_eq!(start["shell_enforcement"], "none");
    let end = &of_type(&log, "session_end")[0]["details"];
    assert_eq!(*end, serde_json::json!({"exit_code": 0}));
}

#[test]
fn default_run_starts_no_bwrap_and_records_todays_keys() {
    let site = Site::new();
    assert_default_session(&site);
}

/// The two lists that only compose mode reads do nothing without it, and the operator is told.
#[test]
fn keys_for_compose_mode_are_named_as_unused_in_default_mode() {
    let site = Site::new();
    site.policy("  mode: default\n  compose_read_paths: [/opt]");
    let out = site.run(&[], &["/bin/true"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let told = stderr(&out);
    assert_eq!(told.matches("no effect").count(), 1, "{told}");
}

#[test]
fn help_names_the_flag_and_its_two_values() {
    for subcommand in ["run", "wrap"] {
        let site = Site::new();
        let out = site.cli(subcommand).arg("--help").output().unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        let at = text.find("--sandbox-mode").expect("the flag is named");
        let entry = &text[at..];
        for value in ["default", "compose-bwrap"] {
            assert!(entry.contains(value), "{subcommand}: {entry}");
        }
    }
}

// --- launches that are refused before anything exists --------------------------------------------

#[test]
fn a_launch_that_cannot_keep_compose_mode_is_refused() {
    let site = Site::new();
    let [manifest, settings] = site.emit(CLAUDE);
    let [codex, _] = site.emit(CODEX);
    let program = site.program.to_str().unwrap();
    let command = [program, "--settings", settings.as_str()];
    let hooks = ["--require-hooks", "claude", "--hook-manifest", &manifest];
    let codex = ["--require-hooks", "codex", "--hook-manifest", &codex];
    let cases: [(&str, Vec<&str>, &str); 5] = [
        ("no hooks", vec![], "needs --require-hooks claude"),
        ("Codex", codex.to_vec(), "is not available for Codex"),
        (
            "any program",
            [&hooks[..], &["--hook-arbitrary-command"]].concat(),
            "starts only the pinned Claude Code binary",
        ),
        (
            "shims",
            [&hooks[..], &["--enable-shims"]].concat(),
            "replaces the shims; do not pass --enable-shims",
        ),
        (
            "an ordinary hook configuration",
            hooks.to_vec(),
            "emit it with --compose-sandbox",
        ),
    ];
    for by_policy in [false, true] {
        site.policy(["", "  mode: compose_bwrap"][usize::from(by_policy)]);
        let mode = if by_policy { &[][..] } else { &COMPOSE };
        for (shown, options, why) in &cases {
            let out = site.run(&[mode, options].concat(), &command);
            site.assert_refused(shown, &out, why);
        }
    }
}

/// The settings of compose mode turn a sandbox on that cannot start under Landlock.
#[test]
fn a_compose_configuration_is_refused_in_default_mode() {
    let site = Site::new();
    let [manifest, settings] = site.emit_compose();
    let hooks = ["--require-hooks", "claude", "--hook-manifest", &manifest];
    let command = [site.program.to_str().unwrap(), "--settings", &settings];
    let out = site.run(&hooks, &command);
    site.assert_refused("run", &out, "turns the vendor sandbox on");
    let path = format!("{}:/usr/bin:/bin", site.root.join("vendor").display());
    let mut wrap = site.cli("wrap");
    wrap.env("PATH", path)
        .args(["claude", "--config", "policy.yaml", "--dry-run"])
        .args(["--require-hooks", &manifest]);
    let out = wrap.output().unwrap();
    site.assert_refused("dry run", &out, "turns the vendor sandbox on");
}

/// The settings hold what one policy denies.
#[test]
fn settings_for_another_policy_are_refused() {
    let site = Site::new();
    let [manifest, settings] = site.emit_compose();
    let hooks = ["--require-hooks", "claude", "--hook-manifest", &manifest];
    let command = [site.program.to_str().unwrap(), "--settings", &settings];
    let policy = site.root.join("policy.yaml");
    let text = fs::read_to_string(&policy).unwrap();
    fs::write(&policy, text.replace("[~/.ssh]", "[~/.ssh, more.env]")).unwrap();
    let out = site.run(&[&COMPOSE[..], &hooks].concat(), &command);
    site.assert_refused("run", &out, "emit it again");
}

#[test]
fn emit_compose_needs_claude_a_policy_and_a_vendor_binary() {
    let site = Site::new();
    let vendor = site.program.to_str().unwrap();
    let dir = site.root.join("hooks");
    let output = ["--output-dir", dir.to_str().unwrap()];
    for (options, missing) in [
        (
            vec![
                "--vendor",
                "codex",
                "--config",
                "policy.yaml",
                "--vendor-bin",
                vendor,
            ],
            "Claude Code",
        ),
        (
            vec!["--vendor", "claude", "--vendor-bin", vendor],
            "--config",
        ),
        (
            vec!["--vendor", "claude", "--config", "policy.yaml"],
            "--vendor-bin",
        ),
    ] {
        let mut emit = site.cli("hook-config");
        emit.args(["emit", "--compose-sandbox"]);
        let out = emit.args(output).args(options).output().unwrap();
        assert!(!out.status.success(), "{missing}");
        assert!(
            stderr(&out).contains(missing),
            "{missing}: {}",
            stderr(&out)
        );
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0, "{missing}");
    }
}

#[test]
fn the_flag_cannot_turn_off_what_the_policy_asks_for() {
    let site = Site::new();
    site.policy("  mode: compose_bwrap");
    let why = "the policy asks for it and --sandbox-mode default would turn it off";
    let off = ["--sandbox-mode", "default"];
    let out = site.run(&off, &["/bin/true"]);
    site.assert_refused("run", &out, why);
    for dry_run in [&[][..], &["--dry-run"]] {
        let mut wrap = site.cli("wrap");
        wrap.args(["claude", "--config", "policy.yaml"]);
        let out = wrap.args(off).args(dry_run).output().unwrap();
        site.assert_refused("wrap", &out, why);
    }
}

#[test]
fn a_dry_run_makes_the_same_plan_checks() {
    let site = Site::new();
    let path = format!("{}:/usr/bin:/bin", site.root.join("vendor").display());
    let [manifest, _] = site.emit(CLAUDE);
    let cases = [
        (vec![], "needs --require-hooks claude"),
        (
            vec!["--require-hooks", manifest.as_str()],
            "emit it with --compose-sandbox",
        ),
    ];
    for (hooks, why) in cases {
        let mut wrap = site.cli("wrap");
        wrap.env("PATH", &path)
            .args(["claude", "--config", "policy.yaml", "--dry-run"])
            .args(COMPOSE)
            .args(hooks);
        site.assert_refused("dry run", &wrap.output().unwrap(), why);
    }
}

// --- the namespace box ---------------------------------------------------------------------------

const BWRAP: &str = "/usr/bin/bwrap";
const SOCAT: &str = "/usr/bin/socat";
/// What the vendor answers when its sandbox works.
const STATUS: &str = r#"{"supported":true,"enabled":true,"strictMode":true,"unavailableReason":null,"statusVersion":3}"#;

/// Helpers of the programs that run in the box: `told` names the error of an operation.
const PRELUDE: &str = r#"
import ctypes, errno, json, os, socket, subprocess, sys
def told(operation, *args):
    try:
        operation(*args)
    except OSError as failure:
        return errno.errorcode.get(failure.errno, "?")
    return "ok"
def write(path):
    with open(path, "w") as out:
        out.write("x")
def connect(family, address, kind=socket.SOCK_STREAM):
    with socket.socket(family, kind) as link:
        link.settimeout(5)
        link.connect(address)
def line_from(port):
    with socket.create_connection(("127.0.0.1", port), 5) as link:
        return link.makefile().readline()
"#;

fn executable(path: &Path, text: &str) {
    let _ = fs::remove_file(path);
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// Processes with `mark` somewhere in their command line.
fn processes_naming(mark: &str) -> usize {
    let all = fs::read_dir("/proc").unwrap().flatten();
    all.filter(|entry| {
        let line = fs::read(entry.path().join("cmdline")).unwrap_or_default();
        String::from_utf8_lossy(&line).contains(mark)
    })
    .count()
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The box of a session at `site`, with the real tools unless a test names others.
struct Boxed {
    // Dropped before the site, which could not be removed while this exists.
    _dir: BoxDir,
    _project: ProjectDir,
    site: Site,
    cfg: Config,
    session: PathBuf,
    tools: ComposeTools,
    settings: PathBuf,
    vendor: PathBuf,
    spec: BoxSpec,
    env: Vec<(String, String)>,
}

impl Boxed {
    fn new() -> Self {
        Self::with(Site::new(), BWRAP.into(), SOCAT.into())
    }

    /// With programs of the test in place of the tools.
    fn with_tools(bwrap: Option<&str>, socat: Option<&str>) -> Self {
        let site = Site::new();
        let place = |name: &str, text: Option<&str>, real: &str| match text {
            Some(text) => {
                let path = site.root.join("tools").join(name);
                executable(&path, text);
                path
            }
            None => PathBuf::from(real),
        };
        fs::create_dir(site.root.join("tools")).unwrap();
        let bwrap = place("bwrap", bwrap, BWRAP);
        let socat = place("socat", socat, SOCAT);
        Self::with(site, bwrap, socat)
    }

    fn with(site: Site, bwrap: PathBuf, socat: PathBuf) -> Self {
        for tool in [BWRAP, SOCAT] {
            assert!(Path::new(tool).exists(), "{tool} is not installed");
        }
        for dir in ["home/.ssh", "home/.aws", "ws/.git/hooks", "ws/keys"] {
            fs::create_dir_all(site.root.join(dir)).unwrap();
        }
        fs::write(site.ws.join(".env"), "TL_FAKE_ONLY").unwrap();
        fs::create_dir_all(site.root.join("tools")).unwrap();
        site.policy(&format!(
            "  compose_read_paths: [\"{}\"]",
            site.root.join("tools").display()
        ));
        let policy = site.root.join("policy.yaml");
        let text = fs::read_to_string(&policy).unwrap();
        fs::write(&policy, text.replace("[~/.ssh]", "[~/.ssh, .env, keys]")).unwrap();
        // `deny_read` is relative to the workspace, as in every policy.
        let cfg = Config::from_file(&policy).unwrap();
        executable(&site.program, &format!("#!/bin/sh\necho '{STATUS}'\n"));
        let [_, settings] = site.emit_compose();

        let session = site.root.join("t/tl-0123456789abcdef");
        fs::create_dir_all(session.join("tmp")).unwrap();
        check_tmpdir(&session.join("tmp")).unwrap();
        fs::write(session.join("session-ca.pem"), "fixture").unwrap();
        let project = ProjectDir::ensure(&site.ws).unwrap();
        let dir = BoxDir::create(&session).unwrap();
        let tools = ComposeTools::unchecked(bwrap, socat).pinned().unwrap();
        let settings = PathBuf::from(settings);
        let files = [
            installed_bin().to_path_buf(),
            site.program.clone(),
            settings.clone(),
            session.join("session-ca.pem"),
        ];
        let spec = BoxSpec::build(&BoxRequest {
            cfg: &cfg,
            base_dir: &site.root,
            home: &site.root.join("home"),
            workspace: &site.ws,
            session: &session,
            tools: &tools,
            taintlock_bin: installed_bin(),
            vendor_bin: &site.program,
            files: &files,
        })
        .unwrap();
        let path = format!("{}:/usr/bin:/bin", site.root.join("tools").display());
        let path = box_path(path.as_ref(), &spec, &tools).unwrap();
        let env = [
            ("PATH", path),
            (
                "HOME",
                site.root.join("home").to_string_lossy().into_owned(),
            ),
            ("TMPDIR", session.join("tmp").to_string_lossy().into_owned()),
        ];
        Self {
            env: env.map(|(name, value)| (name.to_string(), value)).into(),
            vendor: site.program.clone(),
            site,
            cfg,
            session,
            tools,
            settings,
            spec,
            _project: project,
            _dir: dir,
        }
    }

    fn command(&self, command: &[&str]) -> Command {
        let command: Vec<_> = command.iter().map(|arg| arg.to_string()).collect();
        let mut launch = Command::new(&self.spec.bwrap);
        launch
            .args(self.spec.argv(&command))
            .env_clear()
            .envs(self.env.iter().cloned())
            .stdin(Stdio::null());
        launch
    }

    fn run(&self, command: &[&str]) -> Output {
        self.command(command).output().unwrap()
    }

    /// Run a program in the box that ends with `print(json.dumps(...))`.
    fn python(&self, code: &str, args: &[&Path]) -> Value {
        let code = format!("{PRELUDE}{code}");
        let args = args.iter().map(|arg| arg.to_str().unwrap());
        let command: Vec<_> = ["/usr/bin/python3", "-IS", "-c", &code]
            .into_iter()
            .chain(args)
            .collect();
        let out = self.run(&command);
        assert!(out.status.success(), "{}", stderr(&out));
        serde_json::from_slice(&out.stdout).unwrap()
    }

    /// Answer every connection to the named door with one line.
    fn door(&self, name: &str, line: &'static str) {
        let listener = UnixListener::bind(self.session.join("box").join(name)).unwrap();
        std::thread::spawn(move || {
            for link in listener.incoming() {
                let _ = link.unwrap().write_all(line.as_bytes());
            }
        });
    }

    async fn trial(
        &self,
        change: impl FnOnce(&mut Trial),
    ) -> taintlock::error::Result<TrialReport> {
        let mut trial = Trial {
            spec: &self.spec,
            tools: &self.tools,
            cfg: &self.cfg,
            vendor: &self.vendor,
            settings: &self.settings,
            env: &self.env,
            limit: TRIAL_LIMIT,
            skip_shell_door: false,
        };
        change(&mut trial);
        let report = trial.run().await;
        // Nothing of it is left, whatever it found.
        let mark = self.session.to_str().unwrap();
        wait_until("the trial left a process", || processes_naming(mark) == 0);
        for door in ["a.sock", "s.sock", "k.sock"] {
            assert!(!self.session.join("box").join(door).exists(), "{door}");
        }
        report
    }

    async fn trial_fails(&self, why: &str) -> String {
        let told = self.trial(|_| ()).await.unwrap_err().to_string();
        let start = "compose mode: the bubblewrap trial failed: ";
        assert!(told.contains(&format!("{start}{why}")), "{told}");
        assert!(told.ends_with("; the command was not started"), "{told}");
        told
    }
}

#[test]
fn the_box_has_no_way_out_by_tcp_or_udp() {
    let seen = Boxed::new().python(
        r#"
print(json.dumps([
    told(connect, socket.AF_INET, ("192.0.2.1", 443)),
    told(connect, socket.AF_INET6, ("2001:db8::1", 443)),
    told(connect, socket.AF_INET, ("192.0.2.1", 53), socket.SOCK_DGRAM),
    told(connect, socket.AF_INET6, ("2001:db8::1", 53), socket.SOCK_DGRAM),
]))"#,
        &[],
    );
    assert_eq!(seen, json!(vec!["ENETUNREACH"; 4]));
}

/// The box has a `/tmp` of its own. A site below the host's `/tmp` therefore lies in it, except for
/// what is bound, and one elsewhere does not. Both hold whatever `TMPDIR` this process has.
#[test]
fn only_the_workspace_and_the_temporary_directory_can_be_written() {
    let tmp = Path::new("/tmp");
    let other = Some(std::env::temp_dir()).filter(|dir| !dir.starts_with(tmp));
    let other = other.unwrap_or_else(|| PathBuf::from("/var/tmp"));
    for (base, beside) in [(other.as_path(), "EROFS"), (tmp, "ok")] {
        let site = Site::new_in(base);
        let boxed = Boxed::with(site, BWRAP.into(), SOCAT.into());
        // Beside the bound program in the build directory, which is never in the box's `/tmp`.
        let id = boxed.site.root.file_name().unwrap().to_str().unwrap();
        let installed = installed_bin().with_file_name(format!("written-{id}"));
        let outside = boxed.site.root.join("x");
        let session = boxed.session.join("x");
        let private = tmp.join(format!("written-{id}"));
        let shared = Path::new("/dev/shm").join(format!("written-{id}"));
        let seen = boxed.python(
            r#"
refused = ["/usr/x", "/etc/x", "/x", "/run/x", "/var/x", sys.argv[1]]
refused += [".git/hooks/pre-commit", ".claude/settings.json", ".claude/x"]
allowed = ["written", os.environ["TMPDIR"] + "/written"] + sys.argv[4:]
groups = (refused, sys.argv[2:4], allowed)
print(json.dumps([[told(write, path) for path in paths] for paths in groups]))"#,
            &[&installed, &outside, &session, &private, &shared],
        );
        let expected = json!([vec!["EROFS"; 9], vec![beside; 2], vec!["ok"; 4]]);
        assert_eq!(seen, expected, "{}", base.display());
        // Two places reach the host. What was written elsewhere was the box's own and went with it.
        assert!(boxed.site.ws.join("written").exists());
        assert!(boxed.session.join("tmp/written").exists());
        for path in [&installed, &outside, &session, &private, &shared] {
            assert!(!path.exists(), "{}", path.display());
        }
    }
}

#[test]
fn a_write_to_the_home_directory_never_reaches_the_host() {
    let boxed = Boxed::new();
    let home = boxed.site.root.join("home");
    fs::write(home.join(".bashrc"), "before").unwrap();
    let seen = boxed.python(
        r#"
home = os.environ["HOME"]
os.mkdir(home + "/.ssh")
print(json.dumps([told(write, home + "/" + name) for name in (".bashrc", ".ssh/authorized_keys")]))"#,
        &[],
    );
    assert_eq!(seen, json!(["ok", "ok"]));
    assert_eq!(fs::read_to_string(home.join(".bashrc")).unwrap(), "before");
    assert!(!home.join(".ssh/authorized_keys").exists());
}

#[test]
fn credentials_of_the_home_directory_do_not_exist_in_the_box() {
    let boxed = Boxed::new();
    let home = boxed.site.root.join("home");
    let names = [
        ".ssh/id_fake",
        ".aws/credentials",
        ".netrc",
        ".git-credentials",
        ".cargo/credentials.toml",
    ];
    fs::create_dir(home.join(".cargo")).unwrap();
    for name in names {
        fs::write(home.join(name), "TL_FAKE_ONLY").unwrap();
    }
    let paths = names.map(|name| home.join(name));
    let seen = boxed.python(
        "print(json.dumps([told(open, path) for path in sys.argv[1:]]))",
        &paths.each_ref().map(PathBuf::as_path),
    );
    assert_eq!(seen, json!(vec!["ENOENT"; 5]));
}

#[test]
fn a_denied_path_in_the_workspace_cannot_be_read_or_replaced() {
    let boxed = Boxed::new();
    let seen = boxed.python(
        r#"
print(json.dumps([
    told(open, ".env"), told(os.listdir, "keys"), told(os.chmod, ".env", 0o600),
    told(os.remove, ".env"), told(os.rename, "keys", "other"),
]))"#,
        &[],
    );
    assert_eq!(seen, json!(["EACCES", "EACCES", "EROFS", "EBUSY", "EBUSY"]));
    let kept = fs::read_to_string(boxed.site.ws.join(".env")).unwrap();
    assert_eq!(kept, "TL_FAKE_ONLY");
}

/// Whoever is root in a user namespace of its own still cannot take a mask off.
#[test]
fn a_nested_user_namespace_cannot_undo_the_mounts() {
    let seen = Boxed::new().python(
        r#"
code = """
import ctypes, errno, json, os
libc = ctypes.CDLL(None, use_errno=True)
def call(function, *args):
    ctypes.set_errno(0)
    return "ok" if function(*args) == 0 else errno.errorcode[ctypes.get_errno()]
MS_RDONLY, MS_REMOUNT, MS_BIND = 1, 32, 4096
seen = [os.getuid(), call(libc.umount2, os.path.abspath(".env").encode(), 0),
        call(libc.mount, None, b"/", None, MS_REMOUNT | MS_BIND, None)]
print(json.dumps(seen + [open(".env").read(), os.listdir("keys")]))
"""
run = subprocess.run(["/usr/bin/unshare", "--user", "--map-root-user", "--mount",
                      "/usr/bin/python3", "-IS", "-c", code], stdout=subprocess.PIPE)
print(json.dumps([json.loads(run.stdout), told(open, ".env"), told(os.listdir, "keys")]))"#,
        &[],
    );
    // Root of that namespace may open the mask itself, and finds nothing in it.
    let nested = json!([0, "EINVAL", "EPERM", "", []]);
    assert_eq!(seen, json!([nested, "EACCES", "EACCES"]));
}

#[test]
fn unix_sockets_of_the_host_are_out_of_reach() {
    let boxed = Boxed::new();
    let path = boxed.site.root.join("x.sock");
    let _named = UnixListener::bind(&path).unwrap();
    let name = format!("taintlock-fixture-{}", std::process::id());
    let address = SocketAddr::from_abstract_name(&name).unwrap();
    let _abstract = UnixListener::bind_addr(&address).unwrap();
    let seen = boxed.python(
        r#"
print(json.dumps([told(connect, socket.AF_UNIX, address)
                  for address in (sys.argv[1], "\0" + sys.argv[2])]))"#,
        &[&path, Path::new(&name)],
    );
    assert_eq!(seen, json!(["ENOENT", "ECONNREFUSED"]));
}

#[test]
fn loopback_works_in_the_box() {
    let seen = Boxed::new().python(
        r#"
def round_trip(family, host, kind):
    with socket.socket(family, kind) as server, socket.socket(family, kind) as client:
        server.bind((host, 0))
        if kind == socket.SOCK_STREAM:
            server.listen()
        client.connect(server.getsockname())
        client.sendall(b"x")
        link = server.accept()[0] if kind == socket.SOCK_STREAM else server
        return link.recv(1).decode()
print(json.dumps([round_trip(family, host, kind)
                  for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1"))
                  for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM)]))"#,
        &[],
    );
    assert_eq!(seen, json!(vec!["x"; 4]));
}

#[test]
fn each_port_of_the_box_leads_to_its_own_door() {
    let boxed = Boxed::new();
    boxed.door("a.sock", "agent\n");
    boxed.door("s.sock", "shell\n");
    // Nothing listens behind the third.
    let seen = boxed.python(
        "print(json.dumps([line_from(port) for port in (28771, 28772, 28773)]))",
        &[],
    );
    assert_eq!(seen, json!(["agent\n", "shell\n", ""]));
}

/// A second forwarder in the same box finds the ports of the first one taken.
#[test]
fn a_command_does_not_start_when_a_port_is_taken() {
    let boxed = Boxed::new();
    let bin = installed_bin().to_str().unwrap();
    let spec = boxed.session.join("box/init.json");
    let init = [bin, "__box-init", "--spec", spec.to_str().unwrap(), "--"];
    let out = boxed.run(&[&init[..], &["/usr/bin/touch", "started"]].concat());
    assert_eq!(out.status.code(), Some(125));
    assert!(stderr(&out).contains("taintlock box: a port inside the box is taken"));
    assert!(!boxed.site.ws.join("started").exists());
}

#[test]
fn the_box_returns_how_the_command_ended() {
    let boxed = Boxed::new();
    for (line, code) in [("exit 7", 7), ("kill -TERM $$", 143), ("exit 0", 0)] {
        let out = boxed.run(&["/bin/sh", "-c", line]);
        assert_eq!(out.status.code(), Some(code), "{line}: {}", stderr(&out));
    }
}

/// The way of a shell request, with the vendor's bridges built by hand.
#[test]
fn a_request_from_a_nested_box_arrives_at_the_shell_door() {
    let boxed = Boxed::new();
    boxed.door("s.sock", "shell\n");
    let seen = boxed.python(
        r#"
import time
bridge = os.environ["TMPDIR"] + "/claude-http-0123456789abcdef.sock"
outer = subprocess.Popen(["socat", "UNIX-LISTEN:%s,fork" % bridge, "TCP:localhost:28772"])
while not os.path.exists(bridge):
    time.sleep(0.01)
code = """
import json, socket, subprocess, sys, time
inner = subprocess.Popen(["socat", "TCP-LISTEN:3128,bind=127.0.0.1,fork", "UNIX-CONNECT:" + sys.argv[1]])
def line_from(port):
    with socket.create_connection(("127.0.0.1", port), 5) as link:
        return link.makefile().readline()
while True:
    try:
        answer = line_from(3128)
        break
    except ConnectionRefusedError:
        time.sleep(0.01)
try:
    direct = line_from(28772)
except ConnectionRefusedError:
    direct = "refused"
print(json.dumps([answer, direct]))
inner.kill()
"""
run = subprocess.run(["bwrap", "--unshare-user", "--unshare-net", "--unshare-pid", "--die-with-parent",
                      "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--",
                      "/usr/bin/python3", "-IS", "-c", code, bridge], stdout=subprocess.PIPE)
outer.kill()
print(run.stdout.decode())"#,
        &[],
    );
    assert_eq!(seen, json!(["shell\n", "refused"]));
}

#[test]
fn the_box_keeps_the_terminal_of_the_session() {
    let boxed = Boxed::new();
    let code = "import os; print(os.isatty(0), os.isatty(1), os.ttyname(0))";
    let command = ["/usr/bin/python3", "-IS", "-c", code].map(str::to_string);
    let mut shown = Vec::new();
    let result = run_in_pty_with_scrubber(
        boxed.spec.bwrap.to_str().unwrap(),
        &boxed.spec.argv(&command),
        &boxed.env,
        &[],
        &boxed.site.ws,
        Arc::new(ScrubRuleSet::empty()),
        &mut shown,
        Some(Duration::from_secs(20)),
    )
    .unwrap();
    assert_eq!(result.exit_code, 0);
    let shown = String::from_utf8(shown).unwrap();
    assert_eq!(shown.trim_end(), "True True /dev/console");
}

#[test]
fn the_box_adds_nothing_to_the_environment_but_its_directory() {
    let boxed = Boxed::new();
    let out = boxed.run(&["/usr/bin/env"]);
    let text = String::from_utf8(out.stdout).unwrap();
    let mut names: Vec<_> = text.lines().map(|l| l.split('=').next().unwrap()).collect();
    names.sort_unstable();
    // bubblewrap sets `PWD` when it enters the workspace.
    assert_eq!(names, ["HOME", "PATH", "PWD", "TMPDIR"]);
}

// --- the trial before a session -------------------------------------------------------------------

/// A bubblewrap that leaves out `drop`, and the argument after it if there is one, from the outer or
/// the nested call. Without `drop` that call fails.
fn bwrap_without(nested: bool, drop: Option<(&str, usize)>) -> String {
    let here = if nested { "=" } else { "!=" };
    let change = match drop {
        None => "exit 1".to_string(),
        Some((arg, count)) => format!(
            r#"n=$#
  while [ "$n" -gt 0 ]; do
    if [ "$1" = {arg} ]; then shift {count}; n=$((n-{count})); else set -- "$@" "$1"; shift; n=$((n-1)); fi
  done"#
        ),
    };
    format!(
        r#"#!/bin/sh
if [ "$1" != --version ] && [ "$(cat /proc/1/comm)" {here} bwrap ]; then
  {change}
fi
exec /usr/bin/bwrap "$@"
"#
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_trial_passes_with_the_real_tools() {
    let report = Boxed::new().trial(|_| ()).await.unwrap();
    assert_eq!((report.passed, report.vendor_status_version), (15, Some(3)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bubblewrap_that_does_less_fails_the_trial() {
    for (nested, drop, why) in [
        (false, None, "the outer box did not start"),
        (
            true,
            None,
            "a nested bubblewrap cannot start inside the box",
        ),
        (
            true,
            Some(("--unshare-net", 1)),
            "the nested box has no mount or network namespace of its own",
        ),
        (
            false,
            Some(("--remount-ro", 2)),
            "a path outside the workspace is writable",
        ),
    ] {
        let boxed = Boxed::with_tools(Some(&bwrap_without(nested, drop)), None);
        boxed.trial_fails(why).await;
    }
}

/// The probe stops at the host's loopback, so it never tries an address outside this host.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_box_on_the_network_of_the_host_fails_the_trial() {
    let drop = Some(("--unshare-net", 1));
    let boxed = Boxed::with_tools(Some(&bwrap_without(false, drop)), None);
    boxed
        .trial_fails("the box shares the host's loopback")
        .await;
    for port in [28771, 28772, 28773] {
        TcpListener::bind(("127.0.0.1", port)).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_door_or_a_tool_that_does_not_work_fails_the_trial() {
    let boxed = Boxed::new();
    let refused = boxed.trial(|trial| trial.skip_shell_door = true).await;
    let told = refused.unwrap_err().to_string();
    assert!(
        told.contains("the shell door cannot be reached from the box"),
        "{told}"
    );
    let boxed = Boxed::with_tools(None, Some("#!/bin/sh\nexit 1\n"));
    boxed
        .trial_fails("the box finds another bwrap or socat")
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vendor_without_a_strict_working_sandbox_fails_the_trial() {
    let boxed = Boxed::new();
    let reason = STATUS.replace("null", "\"no user namespaces\"");
    for answer in [
        STATUS.replace("\"enabled\":true", "\"enabled\":false"),
        STATUS.replace("\"strictMode\":true", "\"strictMode\":false"),
        STATUS.replace("\"unavailableReason\":null,", ""),
        reason,
        format!("{STATUS}\n{STATUS}"),
        "not json".to_string(),
        String::new(),
    ] {
        executable(
            &boxed.site.program,
            &format!("#!/bin/sh\necho '{answer}'\n"),
        );
        let why = "Claude Code does not report a strict, working sandbox";
        boxed.trial_fails(why).await;
    }
    // What it says does not count when it fails.
    executable(
        &boxed.site.program,
        &format!("#!/bin/sh\necho '{STATUS}'; exit 3\n"),
    );
    boxed.trial_fails("Claude Code does not report").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_trial_that_does_not_end_is_ended() {
    let boxed = Boxed::new();
    let mark = format!("6{}", std::process::id());
    let text = format!("#!/bin/sh\nsleep {mark} &\nsetsid sleep {mark}\n");
    executable(&boxed.site.program, &text);
    let began = Instant::now();
    let refused = boxed
        .trial(|trial| trial.limit = Duration::from_secs(3))
        .await;
    assert!(began.elapsed() < Duration::from_secs(10));
    let told = refused.unwrap_err().to_string();
    assert!(told.contains("it did not end within 3 seconds"), "{told}");
    wait_until("a sleep is left", || {
        processes_naming(&format!("sleep\0{mark}")) == 0
    });
}

/// Where AppArmor restricts user namespaces, only the bubblewrap that its profile names works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bubblewrap_that_apparmor_does_not_know_fails_the_trial_with_a_hint() {
    let switch = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns";
    if fs::read_to_string(switch).unwrap_or_default().trim() != "1" {
        println!("skipped: this host does not restrict unprivileged user namespaces");
        return;
    }
    let site = Site::new();
    fs::create_dir(site.root.join("tools")).unwrap();
    let copy = site.root.join("tools/bwrap");
    fs::copy(BWRAP, &copy).unwrap();
    let boxed = Boxed::with(site, copy, SOCAT.into());
    let told = boxed.trial_fails("the outer box did not start").await;
    assert!(told.contains("AppArmor"), "{told}");
}

// --- whole sessions ------------------------------------------------------------------------------

/// Stands in for Claude Code. It says that its sandbox works, runs the registered handlers and obeys
/// them. A step without an announcement is something the agent process does by itself.
const AGENT_PY: &str = r#"#!/usr/bin/python3 -IS
import errno, json, os, socket, subprocess, sys, time
STATUS = '%STATUS%'
if sys.argv[-2:] == ["sandbox", "status"]:
    print(STATUS)
    sys.exit(0)
open("started.vendor", "w").close()
hooks = json.load(open(sys.argv[2]))["hooks"]
steps = json.load(open("steps.json"))

def fire(event, extra):
    entry = hooks[event][0]["hooks"][0]
    payload = {"session_id": "vendor-1", "transcript_path": "/fixture/none", "cwd": os.getcwd(),
               "hook_event_name": event}
    run = subprocess.run([entry["command"]] + entry["args"], capture_output=True,
                         input=json.dumps(dict(payload, **extra)).encode())
    return {"exit": run.returncode, "out": run.stdout.decode(), "err": run.stderr.decode()}

def told(operation, *args):
    try:
        operation(*args)
    except OSError as failure:
        return errno.errorcode.get(failure.errno, "?")
    return "ok"

def write(path):
    with open(path, "w") as out:
        out.write("x")

def tunnel(host, port, data="ping"):
    "What the shell door answers, and what comes back through a tunnel it opened."
    with socket.create_connection(("127.0.0.1", 28772), 5) as link:
        link.sendall(("CONNECT %s:%d HTTP/1.1\r\n\r\n" % (host, port)).encode())
        answer = link.makefile("rb")
        status = int(answer.readline().split()[1])
        while answer.readline().strip():
            pass
        if status != 200:
            return [status, None]
        link.sendall(data.encode() + b"\n")
        return [status, answer.readline().decode().strip()]

class Client:
    "The real client in its serve mode: no login, no model, and no hooks of its own."
    def __init__(self):
        pinned = json.load(open(sys.argv[2]))
        del pinned["hooks"]
        copy = os.environ["TMPDIR"] + "/settings.json"
        with open(copy, "w") as out:
            json.dump(pinned, out)
        self.sandbox = json.load(open(copy))["sandbox"]
        self.last = 0
        self.run = subprocess.Popen([steps["claude"], "--settings", copy, "mcp", "serve"],
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL)
        self.ask("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                "clientInfo": {"name": "fixture", "version": "1"}})
        self.send({"method": "notifications/initialized"})
    def send(self, message):
        self.run.stdin.write(json.dumps(dict(message, jsonrpc="2.0")).encode() + b"\n")
        self.run.stdin.flush()
    def ask(self, method, params):
        self.last += 1
        self.send({"id": self.last, "method": method, "params": params})
        for line in self.run.stdout:
            answer = json.loads(line)
            if answer.get("id") == self.last:
                return answer.get("result", answer)
    def call(self, tool, **arguments):
        answer = self.ask("tools/call", {"name": tool, "arguments": arguments})
        return json.dumps(answer)
    def bash(self, line, **more):
        return self.call("Bash", command=line, description="fixture", **more)

def save():
    with open("results.new", "w") as out:
        json.dump(done, out)
    os.rename("results.new", "results.json")

scope = dict(globals())
done = [fire("SessionStart", {"source": "startup"})]
save()
for number, step in enumerate(steps["steps"]):
    call = {"tool_name": step.get("tool"), "tool_use_id": "call_%d" % number,
            "tool_input": step.get("input", {"command": "fixture"})}
    entry = {"allowed": True}
    if "tool" in step:
        entry["hook"] = fire("PreToolUse", call)
        entry["allowed"] = entry["hook"]["exit"] == 0 and not entry["hook"]["out"]
    if entry["allowed"] and "py" in step:
        exec(step["py"], scope)
        entry["result"] = scope.pop("result", None)
    if entry["allowed"] and "tool" in step:
        entry["end"] = fire("PostToolUse", dict(call, tool_response=step.get("response", "done")))
    done.append(entry)
    save()
"#;

/// Answers every question the same way and counts them.
struct Scripted {
    answers: Mutex<Vec<ApprovalDecision>>,
    asked: Mutex<Vec<String>>,
}

impl Scripted {
    /// `answers` in the order of the questions. Without one left the answer is no.
    fn new(answers: &[ApprovalDecision]) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers.iter().rev().copied().collect()),
            asked: Mutex::default(),
        })
    }
}

impl ApprovalGate for Scripted {
    fn request_approval(
        &self,
        action: &SinkAction,
        _: &str,
        _: &TaintSnapshot,
    ) -> ApprovalDecision {
        self.asked.lock().unwrap().push(action.summary.clone());
        let next = self.answers.lock().unwrap().pop();
        next.unwrap_or(ApprovalDecision::Deny)
    }
}

/// A host that sends every line back. It counts the lines.
struct Echo {
    port: u16,
    lines: Arc<AtomicUsize>,
}

impl Echo {
    fn start() -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let lines = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&lines);
        std::thread::spawn(move || {
            for link in listener.incoming() {
                let (seen, link) = (Arc::clone(&seen), link.unwrap());
                std::thread::spawn(move || {
                    for line in BufReader::new(link.try_clone().unwrap()).lines() {
                        let Ok(line) = line else { return };
                        seen.fetch_add(1, Ordering::SeqCst);
                        let _ = (&link).write_all(format!("{line}\n").as_bytes());
                        // The end of a request's head, for clients that speak HTTP.
                        if line.trim().is_empty() {
                            return;
                        }
                    }
                });
            }
        });
        Self { port, lines }
    }

    fn seen(&self) -> usize {
        self.lines.load(Ordering::SeqCst)
    }
}

const DENY: (&str, &str) = ("shell_network_write: prompt", "shell_network_write: deny");
const LISTED: (&str, &str) = (
    "  llm_hosts: []",
    "  llm_hosts: []\n  shell_hosts: [127.0.0.1]",
);

/// A site whose vendor is the stand-in, pinned in a configuration for compose mode.
struct Session {
    site: Site,
    manifest: String,
    settings: String,
}

impl Session {
    /// With `changes` made to the text of the policy.
    fn new(changes: &[(&str, &str)]) -> Self {
        let site = Site::new();
        let policy = site.root.join("policy.yaml");
        let mut text = fs::read_to_string(&policy).unwrap();
        for (old, new) in changes {
            assert!(text.contains(old), "{old}");
            text = text.replace(old, new);
        }
        fs::write(&policy, text).unwrap();
        executable(&site.program, &AGENT_PY.replace("%STATUS%", STATUS));
        fs::create_dir_all(site.ws.join(".git/hooks")).unwrap();
        let [manifest, settings] = site.emit_compose();
        let session = Self {
            site,
            manifest,
            settings,
        };
        session.steps(json!([]));
        session
    }

    fn steps(&self, steps: Value) {
        let claude = std::env::var_os("PATH").and_then(|path| {
            let found = std::env::split_paths(&path).map(|dir| dir.join("claude"));
            found.into_iter().find(|path| path.exists())
        });
        let text = json!({"steps": steps, "claude": claude});
        fs::write(self.site.ws.join("steps.json"), text.to_string()).unwrap();
    }

    fn command(&self) -> Vec<String> {
        let program = self.site.program.to_string_lossy().into_owned();
        vec![program, "--settings".to_string(), self.settings.clone()]
    }

    fn options(&self) -> SupervisorRunOptions {
        let manifest = PathBuf::from(&self.manifest);
        let mut guard = HookGuardOptions::new(CLAUDE, manifest);
        guard.managed_root = self.site.root.join("managed");
        SupervisorRunOptions {
            config_dir: self.site.root.clone(),
            command: self.command(),
            approval_gate: Arc::new(NonInteractiveDenyGate),
            audit_path_override: None,
            home_dir_override: Some(self.site.root.join("home")),
            secret_backend: None,
            timeout: Some(Duration::from_secs(60)),
            enable_shims: false,
            taintlock_bin_override: Some(installed_bin().to_path_buf()),
            upstream_extra_roots: Vec::new(),
            strict_sandbox: false,
            hook_guard: Some(guard),
            compose: Some(ComposeOptions::default()),
            vault: None,
        }
    }

    /// The session's temporary directory is under that of this process, which the tests share. So
    /// it is short enough only because this suite's own is.
    async fn run_with(&self, options: SupervisorRunOptions) -> Result<String, TaintLockError> {
        let cfg = Config::from_file(&self.site.root.join("policy.yaml")).unwrap();
        let mut shown = Vec::new();
        let result = run_supervised(&cfg, options, &mut shown).await;
        let shown = String::from_utf8_lossy(&shown).into_owned();
        let code = result?.exit_code;
        assert_eq!(code, 0, "{shown}");
        Ok(shown)
    }

    async fn run(&self) -> Vec<Value> {
        self.run_with(self.options()).await.unwrap();
        self.results()
    }

    /// `taintlock run` as an operator would start it.
    fn cli(&self, options: &[&str]) -> Command {
        let mut run = self.site.cli("run");
        run.args(["--config", "policy.yaml", "--non-interactive", "deny"])
            .args(COMPOSE)
            .args(["--require-hooks", "claude", "--hook-manifest"])
            .arg(&self.manifest)
            .args(options)
            .arg("--")
            .args(self.command())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        run
    }

    /// What became of each step, without the start of the session.
    fn results(&self) -> Vec<Value> {
        let text = fs::read_to_string(self.site.ws.join("results.json")).unwrap();
        let mut all: Vec<Value> = serde_json::from_str(&text).unwrap();
        all.remove(0);
        all
    }

    fn log(&self) -> Vec<Value> {
        events(&self.site.audit())
    }

    /// The details of the only record of this type.
    fn detail(&self, name: &str) -> Value {
        let log = self.log();
        let found = of_type(&log, name);
        assert_eq!(found.len(), 1, "{name}: {log:#?}");
        found[0]["details"].clone()
    }

    async fn refused(&self, options: SupervisorRunOptions, why: &str) {
        let told = self.run_with(options).await.unwrap_err().to_string();
        assert!(told.contains(why), "{told}");
        assert!(told.contains("the command was not started"), "{told}");
        self.assert_untouched();
    }

    fn assert_untouched(&self) {
        assert!(!self.site.ws.join("started.vendor").exists());
        assert!(!self.site.ws.join(".claude").exists());
        let log = fs::read_to_string(self.site.audit()).unwrap_or_default();
        assert_eq!(log, "", "a session was recorded");
    }
}

fn shell_step(py: &str) -> Value {
    json!({"tool": "Bash", "py": py})
}

#[test]
fn a_compose_session_starts_and_records_how_it_was_confined() {
    let session = Session::new(&[DENY, LISTED]);
    session.steps(json!([
        shell_step("write('from-the-shell'); result = sorted(os.environ)"),
        {"tool": "Read", "input": {"file_path": "/fixture"}},
    ]));
    fs::write(session.site.ws.join(".env"), "TL_FAKE_ONLY").unwrap();
    let mut run = session.cli(&["--timeout-secs", "60"]);
    run.env("TL_FAKE_ONLY_x", "1").env("LD_PRELOAD", "");
    let out = run.env("TERM", "xterm").output().unwrap();
    let told = stderr(&out);
    assert!(out.status.success(), "{told}");
    assert_eq!(told.matches("taintlock notice: compose mode: ").count(), 1);
    assert!(
        told.contains("closes that door from the first call on"),
        "{told}"
    );
    assert!(session.site.ws.join("from-the-shell").exists());

    let results = session.results();
    let mut names: Vec<_> = serde_json::from_value::<Vec<String>>(results[0]["result"].clone())
        .unwrap()
        .into_iter()
        .filter(|name| {
            !name.contains("CERT")
                && !name.contains("CA_")
                && !name.contains("CAINFO")
                && !name.starts_with("LC_")
        })
        .collect();
    let kept = [
        "COLORTERM",
        "LANG",
        "TZ",
        "USER",
        "LOGNAME",
        "SHELL",
        "COLUMNS",
        "LINES",
    ];
    names.retain(|name| !kept.contains(&name.as_str()) && name != "NO_COLOR");
    let known = [
        "ALL_PROXY",
        "HOME",
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "NO_PROXY",
        "PATH",
        "PWD",
        "TAINTLOCK_IPC_SOCK",
        "TAINTLOCK_IPC_TOKEN",
        "TAINTLOCK_SESSION_ID",
        "TERM",
        "TMPDIR",
        "http_proxy",
        "https_proxy",
        "no_proxy",
    ];
    assert_eq!(names, known);

    let start = session.detail("session_start");
    assert_eq!(start["enforcement_mode"], "compose_bwrap");
    assert_eq!(start["shell_enforcement"], "compose_sandbox");
    let compose = &start["compose"];
    for (tool, path) in [("bwrap", BWRAP), ("socat", SOCAT)] {
        let path = fs::canonicalize(path).unwrap();
        assert_eq!(compose[tool]["path"], json!(path));
        assert_eq!(compose[tool]["sha256"].as_str().unwrap().len(), 64);
        assert!(compose[tool]["version"].as_str().unwrap().contains('.'));
    }
    let ports = json!({"agent": 28771, "shell": 28772, "socks": 28773});
    assert_eq!(compose["box_ports"], ports);
    assert_eq!(compose["shell_hosts"], json!(["127.0.0.1"]));
    assert_eq!(compose["read_only_binds"], 4);
    assert_eq!(
        (&compose["masks"], &compose["write_protected"]),
        (&json!(0), &json!(1))
    );
    assert_eq!(compose["unprotected_missing"], 0);
    assert!(compose["tmpdir_bytes"].as_u64().unwrap() <= 72);
    assert_eq!(compose["project_dir_created"], true);
    let trial = json!({
        "schema": "taintlock.box-probe.v1", "passed": 15, "vendor_status_version": 3,
    });
    assert_eq!(compose["trial"], trial);
    assert_eq!(compose["vendor_settings"]["strict"], true);
    assert_eq!(compose["vendor_settings"]["skill_shell"], "off");
    let keys: Vec<_> = compose.as_object().unwrap().keys().collect();
    let expected = [
        "box_ports",
        "bwrap",
        "masks",
        "project_dir_created",
        "read_only_binds",
        "shell_hosts",
        "socat",
        "tmpdir_bytes",
        "trial",
        "unprotected_missing",
        "vendor_settings",
        "write_protected",
    ];
    assert_eq!(keys, expected);

    let verified = session.detail("hook_session_verified");
    assert_eq!(verified["enforcement_mode"], "compose_bwrap");
    assert_eq!(verified["qualification_eligible"], true);
    let end = session.detail("session_end");
    let expected = json!({
        "exit_code": 0, "enforcement_mode": "compose_bwrap",
        "compose": {
            "tunnels_allowed": 0, "tunnels_refused": 0, "socks_refused": 0, "stubs_removed": 0,
            "stubs_left": [], "project_dir_removed": true,
        },
    });
    assert_eq!(end, expected);
    let left = fs::read_dir(session.site.root.join("t")).unwrap().count();
    assert_eq!(left, 0, "the session directory is left");
}

/// The recorded tunnels follow from the policy. Under the other rule the shell call itself would
/// not have been refused either, because this session has a door for it.
#[test]
fn the_log_of_a_compose_session_can_be_replayed() {
    let echo = Echo::start();
    let session = Session::new(&[LISTED]);
    let connect = format!("result = tunnel('127.0.0.1', {})", echo.port);
    session.steps(json!([{"py": connect}, shell_step(&connect), shell_step("result = 1")]));
    let out = session.cli(&[]).output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let policy = session.site.root.join("policy.yaml");
    let other = session.site.root.join("other.yaml");
    let text = fs::read_to_string(&policy).unwrap();
    fs::write(&other, text.replace(DENY.0, DENY.1)).unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let export = fs::canonicalize(elsewhere.path())
        .unwrap()
        .join("replay.json");
    let mut replay = session.site.cli("replay");
    replay.arg("--trace").arg(session.site.audit());
    replay.arg("--baseline-policy").arg(&policy);
    replay.arg("--candidate-policy").arg(&other);
    let out = replay
        .arg("--export-redacted")
        .arg(&export)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let text = fs::read_to_string(&export).unwrap();
    assert!(!text.contains("unrecognized_event"), "{text}");
    let exported: Value = serde_json::from_str(&text).unwrap();
    let compared = &exported["comparison"];
    let counts = json!({"changed": 1, "hypothetical": 0, "unchanged": 1, "unknown": 0});
    assert_eq!(compared["counts"], counts, "{text}");
    assert_eq!(compared["changes"], json!({"prompt->deny": 1}));
    assert_eq!(compared["unrecorded_sink_calls"], json!([]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_model_route_goes_through_the_agent_door() {
    const SECRET: &str = "TL_FAKE_ONLY_vaulted_0123456789";
    let upstream_ca = Arc::new(SessionCa::generate().unwrap());
    let mock = common::start_mock_upstream(Arc::clone(&upstream_ca)).await;
    let site_secret =
        "secrets:\n  - name: STRIPE_KEY\n    source: {type: env_file, path: vault.env, \
                       key: STRIPE_KEY}\n    inject:\n      - {host: 127.0.0.1, methods: [POST], \
                       path_prefix: /v1/charge, header: Authorization, prefix: \"Bearer \"}";
    let session = Session::new(&[
        ("secrets: []", site_secret),
        ("[example.invalid]", "[127.0.0.1]"),
    ]);
    let vault = session.site.root.join("vault.env");
    fs::write(&vault, format!("STRIPE_KEY={SECRET}\n")).unwrap();
    // The vaulted file is one of the denied paths, so the settings are for this policy.
    let line = format!(
        "result = subprocess.run(['curl', '-sS', '-X', 'POST', '-H', 'Authorization: Bearer ' + \
         os.environ['STRIPE_KEY'], 'https://127.0.0.1:{}/v1/charge'], capture_output=True, \
         text=True).stdout",
        mock.addr.port()
    );
    session.steps(json!([{"py": line}]));
    let mut options = session.options();
    options.upstream_extra_roots = vec![upstream_ca.ca_cert_der()];
    session.run_with(options).await.unwrap();
    let auths = mock.charge_auths.lock().unwrap().clone();
    assert_eq!(auths, [format!("Bearer {SECRET}")]);
    let results = session.results();
    let shown = results[0]["result"].as_str().unwrap();
    assert!(
        shown.starts_with("charged") && !shown.contains(SECRET),
        "{shown}"
    );
    mock.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bash_call_runs_under_deny_and_has_no_tunnel() {
    let echo = Echo::start();
    let session = Session::new(&[DENY, LISTED]);
    let connect = format!("result = tunnel('127.0.0.1', {})", echo.port);
    session.steps(json!([shell_step(&connect)]));
    let results = session.run().await;
    assert_eq!(results[0]["result"], json!([403, null]));
    assert_eq!(echo.seen(), 0);
    let denied = session.detail("taint_sink_denied");
    assert_eq!(denied["policy_rule"], "untrusted_sink_deny");
    assert_eq!(
        session.detail("session_end")["compose"]["tunnels_refused"],
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn under_prompt_the_operator_is_asked_per_tunnel() {
    let echo = Echo::start();
    let session = Session::new(&[LISTED]);
    let port = echo.port;
    let twice = format!("result = [tunnel('127.0.0.1', {port}) for _ in range(2)]");
    session.steps(json!([shell_step(&twice)]));
    let gate = Scripted::new(&[ApprovalDecision::AllowOnce]);
    let mut options = session.options();
    options.approval_gate = Arc::clone(&gate) as Arc<dyn ApprovalGate>;
    session.run_with(options).await.unwrap();
    let results = session.results();
    assert_eq!(results[0]["result"], json!([[200, "ping"], [403, null]]));
    assert_eq!(echo.seen(), 1);
    let asked = gate.asked.lock().unwrap().clone();
    assert_eq!(asked, vec![format!("shell tunnel to 127.0.0.1:{port}"); 2]);
    let end = &session.detail("session_end")["compose"];
    let counts = (&end["tunnels_allowed"], &end["tunnels_refused"]);
    assert_eq!(counts, (&json!(1), &json!(1)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bash_call_that_asks_to_leave_the_sandbox_does_not_run() {
    let session = Session::new(&[]);
    let input = json!({"command": "fixture", "dangerouslyDisableSandbox": true});
    session.steps(json!([{"tool": "Bash", "input": input, "py": "write('ran')"}]));
    let results = session.run().await;
    assert_eq!(results[0]["hook"]["out"], format!("{UNSANDBOXED_DENY}\n"));
    assert!(!session.site.ws.join("ran").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_result_that_reports_an_unsandboxed_run_stops_the_session() {
    let session = Session::new(&[]);
    let mark = format!("71{}", std::process::id());
    let sleep = format!("subprocess.Popen(['setsid', 'sleep', '{mark}'])");
    session.steps(json!([
        {"tool": "Bash", "py": sleep, "response": {"dangerouslyDisableSandbox": true}},
        {"py": "time.sleep(30); write('went-on')"},
    ]));
    let began = Instant::now();
    let told = session.run_with(session.options()).await.unwrap_err();
    assert!(began.elapsed() < Duration::from_secs(20));
    assert!(
        told.to_string().contains("ran outside the sandbox"),
        "{told}"
    );
    assert!(!session.site.ws.join("went-on").exists());
    let end = session.detail("session_end");
    assert_eq!(end["outcome"], "hooks_invalidated");
    assert_eq!(end["compose"]["project_dir_removed"], true);
    let left = || processes_naming(&format!("sleep\0{mark}"));
    wait_until("a process is left", || left() == 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_configured_mcp_server_works_inside_the_box() {
    let server = "mcp_servers:\n  - name: issues\n    command: [python3, mcp.py]\n    \
                  require_lock: true\n    default_source: untrusted\n    \
                  default_sink: external_write\n    tools:\n      \
                  read_issue: {source: untrusted, sink: none}\naudit:";
    let session = Session::new(&[("\naudit:", &format!("\n{server}"))]);
    let ws = &session.site.ws;
    fs::write(ws.join("mcp.py"), common::HARNESS_MCP_PY).unwrap();
    fs::copy(
        session.site.root.join("policy.yaml"),
        ws.join("policy.yaml"),
    )
    .unwrap();
    let bin = installed_bin().display();
    let py = format!(
        r#"
calls = [{{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}},
         {{"jsonrpc": "2.0", "id": 2, "method": "tools/call",
          "params": {{"name": "read_issue", "arguments": {{"id": 1}}}}}}]
run = subprocess.run(["{bin}", "mcp-proxy", "--name", "issues", "--config", "policy.yaml", "--lock",
                      "lock", "--pin-first-run", "--audit", "mcp.jsonl", "--", "python3", "mcp.py"],
                     input="".join(json.dumps(call) + "\n" for call in calls), text=True,
                     capture_output=True)
answers = [json.loads(line) for line in run.stdout.splitlines()]
result = [answers[0]["result"]["tools"][0]["name"], answers[1]["result"]["content"][0]["type"]]
"#
    );
    session.steps(json!([{"py": py}]));
    let results = session.run().await;
    assert_eq!(results[0]["result"], json!(["read_issue", "text"]));
    // The proxy reached the supervisor through its socket.
    let log = session.log();
    assert_eq!(of_type(&log, "taint_marked_untrusted").len(), 1, "{log:#?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn write_outside_the_workspace_fails_for_the_file_tool_route() {
    let session = Session::new(&[]);
    let py = "result = [told(write, path) for path in ('/usr/x', '.claude/settings.json', \
              '.git/hooks/x', 'inside')]";
    session.steps(json!([{"tool": "Write", "input": {"file_path": "/usr/x"}, "py": py}]));
    let results = session.run().await;
    assert_eq!(
        results[0]["result"],
        json!(["EROFS", "EROFS", "EROFS", "ok"])
    );
}

/// The registered handler works on the host and not in the box, because it starts a program that
/// the box does not show. It takes the place of the installed binary, so it lies in the build
/// directory like that: a second bubblewrap has a `/tmp` of its own and would hide it there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hook_self_test_runs_through_the_box() {
    let mut session = Session::new(&[]);
    let root = session.site.root.clone();
    let hidden = root.join("hidden");
    fs::create_dir(&hidden).unwrap();
    fs::copy(installed_bin(), hidden.join("taintlock")).unwrap();
    let shown = installed_bin().parent().unwrap();
    let place = tempfile::tempdir_in(shown).unwrap();
    let handler = fs::canonicalize(place.path()).unwrap().join("handler");
    session
        .site
        .policy(&format!("  compose_read_paths: [\"{}\"]", shown.display()));
    let script = format!(
        "#!/bin/sh\ncase \"$1\" in __box-*) exec {} \"$@\";; esac\nexec {} \"$@\"\n",
        installed_bin().display(),
        hidden.join("taintlock").display()
    );
    executable(&handler, &script);
    fs::set_permissions(&handler, fs::Permissions::from_mode(0o555)).unwrap();
    fs::remove_dir_all(root.join("hooks/compose")).unwrap();
    [session.manifest, session.settings] = session.site.emit_compose_for(Some(&handler));
    let why = "the hook self-test failed";
    session.refused(session.options(), why).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missing_project_directory_is_created_and_removed() {
    let session = Session::new(&[]);
    let project = session.site.ws.join(".claude");
    let py = "result = [os.path.isdir('.claude'), told(write, '.claude/x')]";
    session.steps(json!([{"py": py}]));
    assert!(!project.exists());
    let results = session.run().await;
    assert_eq!(results[0]["result"], json!([true, "EROFS"]));
    assert!(!project.exists());
    // One that was there before is not touched.
    fs::create_dir(&project).unwrap();
    fs::remove_file(session.site.audit()).unwrap();
    session.run().await;
    assert!(project.is_dir());
    let start = &session.detail("session_start")["compose"];
    let end = &session.detail("session_end")["compose"];
    let told = (&start["project_dir_created"], &end["project_dir_removed"]);
    assert_eq!(told, (&json!(false), &json!(false)));
}

#[test]
fn wrap_dry_run_names_the_mode_and_starts_nothing() {
    let session = Session::new(&[]);
    let vendor = session.site.root.join("vendor");
    let mut wrap = session.site.cli("wrap");
    wrap.env("PATH", format!("{}:/usr/bin:/bin", vendor.display()))
        .args(["claude", "--config", "policy.yaml", "--dry-run"])
        .args(COMPOSE)
        .args(["--require-hooks", &session.manifest]);
    let out = wrap.output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let shown = String::from_utf8(out.stdout.clone()).unwrap();
    assert!(shown.contains("sandbox_mode=compose_bwrap: bubblewrap trial not run"));
    assert!(stderr(&out).contains("taintlock notice: compose mode: "));
    session.assert_untouched();
}

#[test]
fn a_default_session_right_after_a_compose_session_is_todays_session() {
    let session = Session::new(&[]);
    let out = session.cli(&[]).output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    fs::remove_file(session.site.audit()).unwrap();
    assert_default_session(&session.site);
}

// --- sessions that do not start, or that end early ------------------------------------------------

#[test]
fn a_long_temporary_directory_is_refused() {
    let session = Session::new(&[]);
    let base = session.site.root.join("t");
    // Eighty bytes with the names of the session's own directories.
    let own = "/tl-0123456789abcdef/tmp".len();
    let long = base.join("x".repeat(80 - own - base.as_os_str().len() - 1));
    fs::create_dir(&long).unwrap();
    let out = session.cli(&[]).env("TMPDIR", &long).output().unwrap();
    assert!(!out.status.success());
    let told = stderr(&out);
    assert!(told.contains("compose mode: "), "{told}");
    assert!(told.contains("longer than 72 bytes"), "{told}");
    session.assert_untouched();
    assert_eq!(fs::read_dir(&long).unwrap().count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missing_tool_is_refused() {
    let session = Session::new(&[]);
    let nowhere = session.site.root.join("nowhere");
    for (bwrap, socat, name) in [
        (
            &nowhere,
            Path::new(SOCAT),
            "bubblewrap (bwrap) was not found",
        ),
        (
            &PathBuf::from(BWRAP),
            nowhere.as_path(),
            "socat was not found",
        ),
    ] {
        let mut options = session.options();
        options.compose = Some(ComposeOptions {
            tools: Some(ComposeTools::unchecked(bwrap.clone(), socat.into())),
        });
        session.refused(options, name).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_layer_that_touches_the_sandbox_is_refused() {
    let session = Session::new(&[]);
    let root = &session.site.root;
    let sandbox = r#"{"sandbox": {"excludedCommands": ["curl"]}}"#;
    for (layer, text) in [
        ("home/.claude/settings.json", sandbox),
        (".claude/settings.json", sandbox),
        ("managed/etc/claude-code/managed-settings.d/x.json", sandbox),
        (
            "home/.claude/settings.json",
            r#"{"disableSkillShellExecution": false}"#,
        ),
    ] {
        let layer = root.join(layer);
        fs::create_dir_all(layer.parent().unwrap()).unwrap();
        fs::write(&layer, text).unwrap();
        let told = session.run_with(session.options()).await.unwrap_err();
        assert!(
            told.to_string().contains("another settings layer"),
            "{told}"
        );
        session.assert_untouched();
        fs::remove_file(&layer).unwrap();
    }
    session.run().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_layer_that_appears_during_a_session_ends_it() {
    let session = Session::new(&[]);
    let layer = session.site.root.join("home/.claude/settings.json");
    fs::create_dir(layer.parent().unwrap()).unwrap();
    session.steps(json!([{"py": "write('running'); time.sleep(30); write('went-on')"}]));
    let running = session.site.ws.join("running");
    let writer = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !running.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(300));
        fs::write(&layer, r#"{"sandbox": {"enabled": false}}"#).unwrap();
        Instant::now()
    });
    session.run_with(session.options()).await.unwrap_err();
    assert!(writer.join().unwrap().elapsed() < Duration::from_secs(5));
    assert_eq!(
        session.detail("session_end")["outcome"],
        "hooks_invalidated"
    );
    assert!(!session.site.ws.join("went-on").exists());
    let mark = session.site.program.to_str().unwrap();
    wait_until("the vendor is left", || processes_naming(mark) == 0);
}

/// Everything of a session that could outlive it: a program in the background, and one that left
/// its process group.
fn sleepers(mark: &str) -> Value {
    let py = format!(
        "[subprocess.Popen(start + ['sleep', '{mark}'], stdout=subprocess.DEVNULL, \
         stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for start in ([], ['setsid'])]"
    );
    shell_step(&py)
}

fn assert_gone(session: &Session, mark: &str) {
    let root = session.site.root.join("t");
    let root = root.to_str().unwrap();
    let sleep = format!("sleep\0{mark}");
    wait_until("a process is left", || {
        processes_naming(root) + processes_naming(&sleep) == 0
    });
}

#[test]
fn nothing_outlives_a_session_however_it_ends() {
    // The last way ends the session inside a call, whose end is then never reported.
    for (way, in_call, code) in [
        ("exit", false, 0),
        ("timeout", false, 1),
        ("TERM", false, 143),
        ("KILL", false, -1),
        ("TERM", true, 1),
    ] {
        let session = Session::new(&[]);
        let mark = format!("8{}{}", way.len(), std::process::id());
        // Outside a call the file appears only after the call before it was reported as finished.
        let pause = if way == "exit" { 0 } else { 60 };
        let py = format!("write('running'); time.sleep({pause})");
        let last = if in_call {
            shell_step(&py)
        } else {
            json!({"py": py})
        };
        session.steps(json!([sleepers(&mark), last]));
        let limit = if way == "timeout" { "6" } else { "60" };
        let child = session.cli(&["--timeout-secs", limit]).spawn().unwrap();
        let sleep = format!("sleep\0{mark}");
        let running = session.site.ws.join("running");
        let deadline = Instant::now() + Duration::from_secs(20);
        while !running.exists() {
            assert!(Instant::now() < deadline, "{way}: it did not start");
            std::thread::sleep(Duration::from_millis(10));
        }
        if way.chars().all(char::is_uppercase) {
            assert_eq!(processes_naming(&sleep), 2, "{way}");
            let signal = format!("-{way}");
            let pid = child.id().to_string();
            assert!(Command::new("kill")
                .args([signal, pid])
                .status()
                .unwrap()
                .success());
        }
        let out = child.wait_with_output().unwrap();
        let told = stderr(&out);
        assert_eq!(out.status.code().unwrap_or(-1), code, "{way}: {told}");
        assert_eq!(told.contains("incomplete"), in_call, "{way}: {told}");
        assert_gone(&session, &mark);
        let left = fs::read_dir(session.site.root.join("t")).unwrap().count();
        assert_eq!(left, usize::from(way == "KILL"), "{way}: session directory");
        match way {
            "exit" => assert_eq!(session.detail("session_end")["exit_code"], 0),
            "timeout" => assert_eq!(session.detail("session_end")["outcome"], "timed_out"),
            "TERM" => assert_eq!(session.detail("session_interrupted")["exit_code"], 143),
            _ => assert!(of_type(&session.log(), "session_end").is_empty()),
        }
    }
}

/// Names under which the vendor's sandbox leaves its placeholders, here taken by files of the user
/// that look just like one.
const LOOKALIKES: [&str; 4] = [".bashrc", ".gitconfig", ".git/config", ".git/config.lock"];

/// Make each of `names` an empty read-only file in the workspace, as the vendor's sandbox does.
/// Returns what tells it from another file of the same name.
fn lookalikes(session: &Session, names: &[&'static str]) -> Vec<(&'static str, u64)> {
    let make = |name: &&'static str| {
        let path = session.site.ws.join(name);
        fs::write(&path, "").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
        (*name, fs::symlink_metadata(&path).unwrap().ino())
    };
    names.iter().map(make).collect()
}

fn assert_kept(session: &Session, files: &[(&'static str, u64)], shown: &str) {
    let now = |name: &str| fs::symlink_metadata(session.site.ws.join(name)).ok();
    let now = files
        .iter()
        .map(|(name, _)| (*name, now(name).map_or(0, |meta| meta.ino())));
    assert_eq!(now.collect::<Vec<_>>(), files, "{shown}: files of the user");
}

/// What is kept about the placeholders of sessions that did not come to their end.
fn stub_records(session: &Session) -> Vec<PathBuf> {
    let dir = session.site.root.join("home/.local/state/taintlock");
    let entries = fs::read_dir(dir.join("compose-stubs"));
    let entries = entries.into_iter().flatten().flatten();
    entries.map(|entry| entry.path()).collect()
}

/// What the stand-in does as the vendor's sandbox would while a shell call runs.
const LEAVE_STUBS: &str = "[(open(name, 'x').close(), os.chmod(name, 0o444)) \
                           for name in ('.mcp.json', '.zshrc')]; ";
const LEFT_STUBS: [&str; 2] = [".mcp.json", ".zshrc"];

fn wait_for(path: &Path, shown: &str) {
    let deadline = Instant::now() + Duration::from_secs(40);
    while !path.exists() {
        assert!(Instant::now() < deadline, "{shown}: it did not start");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn an_idle_session_keeps_files_that_look_like_placeholders() {
    let session = Session::new(&[]);
    let files = lookalikes(&session, &LOOKALIKES);
    let out = session.cli(&[]).output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert_kept(&session, &files, "idle");
    let end = &session.detail("session_end")["compose"];
    // They are named, because nobody can tell them from what a killed session left.
    let told = (&end["stubs_removed"], &end["stubs_left"]);
    assert_eq!(told, (&json!(0), &json!(LOOKALIKES)));
    assert_eq!(stub_records(&session), Vec::<PathBuf>::new());
}

/// A name that could not be looked at before the command started counts as taken.
#[test]
fn a_name_that_could_not_be_looked_at_is_kept() {
    let session = Session::new(&[]);
    let files = lookalikes(&session, &[".git/config"]);
    let git = session.site.ws.join(".git");
    let mode = |mode| fs::set_permissions(&git, fs::Permissions::from_mode(mode)).unwrap();
    session.steps(json!([{"py": "os.chmod('.git', 0o755)"}]));
    mode(0o000);
    let out = session.cli(&[]).output().unwrap();
    mode(0o755);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_kept(&session, &files, "unreadable");
    let end = &session.detail("session_end")["compose"];
    assert_eq!(end["stubs_removed"], 0);
}

/// End a session with files of the user and placeholders of its own in the workspace, in one of
/// several ways before its command is done.
fn end_early(way: &str) -> Session {
    let session = Session::new(&[]);
    let files = lookalikes(&session, &LOOKALIKES);
    let py = format!("{LEAVE_STUBS} write('running'); time.sleep(60)");
    session.steps(json!([{"py": py}]));
    let limit = if way == "timeout" { "6" } else { "60" };
    let child = session.cli(&["--timeout-secs", limit]).spawn().unwrap();
    wait_for(&session.site.ws.join("running"), way);
    for name in LEFT_STUBS {
        assert!(session.site.ws.join(name).exists(), "{way}: {name}");
    }
    if way == "layer" {
        let layer = session.site.root.join("home/.claude/settings.json");
        fs::create_dir(layer.parent().unwrap()).unwrap();
        fs::write(layer, r#"{"sandbox": {"enabled": false}}"#).unwrap();
    }
    if way == "TERM without a log" {
        fs::remove_file(session.site.audit()).unwrap();
    }
    if way.starts_with("TERM") {
        let pid = child.id().to_string();
        assert!(Command::new("kill").arg(pid).status().unwrap().success());
    }
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success(), "{way}");
    assert_kept(&session, &files, way);
    for name in LEFT_STUBS {
        assert!(!session.site.ws.join(name).exists(), "{way}: {name}");
    }
    assert_eq!(stub_records(&session), Vec::<PathBuf>::new(), "{way}");
    session
}

#[test]
fn a_session_that_ends_early_keeps_them_too_and_removes_its_own() {
    for way in ["timeout", "TERM", "layer"] {
        let end = &end_early(way).detail("session_end")["compose"];
        let told = (&end["stubs_removed"], &end["stubs_left"]);
        assert_eq!(told, (&json!(2), &json!(LOOKALIKES)), "{way}");
    }
}

/// Without its log a session returns before it could say anything about its end. What is dropped
/// then cleans up by the same rule.
#[test]
fn a_session_that_cannot_record_its_end_keeps_them_too() {
    let session = end_early("TERM without a log");
    assert!(!session.site.audit().exists(), "the end was recorded");
}

/// Kill a session that did `py` and then stays idle.
fn kill_after(session: &Session, py: &str, recorded: &[&str]) {
    let py = format!("{py}write('running'); time.sleep(60)");
    session.steps(json!([{"py": py}]));
    let mut child = session.cli(&["--timeout-secs", "90"]).spawn().unwrap();
    wait_for(&session.site.ws.join("running"), "the killed session");
    wait_until_recorded(session, recorded);
    child.kill().unwrap();
    child.wait().unwrap();
    fs::remove_file(session.site.audit()).unwrap();
}

/// Wait until the record tells of placeholders under all of these names. A new record is under
/// another name while it is written, and a kill at that moment leaves the old one.
fn wait_until_recorded(session: &Session, names: &[&str]) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let is_record = |path: &PathBuf| path.extension().is_some_and(|kind| kind == "json");
        let record = stub_records(session).into_iter().find(is_record);
        let text = record.and_then(|path| fs::read_to_string(path).ok());
        let text = text.unwrap_or_default();
        if names.iter().all(|name| text.contains(&format!("{name:?}"))) {
            return;
        }
        assert!(Instant::now() < deadline, "{names:?} not recorded: {text}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Device, inode, mode, links and size.
fn facts(path: &Path) -> (u64, u64, u32, u64, u64) {
    let meta = fs::symlink_metadata(path).unwrap();
    let mode = meta.permissions().mode() & 0o7777;
    (meta.dev(), meta.ino(), mode, meta.nlink(), meta.len())
}

/// The name was free when the killed session started, but that session never had a file there.
#[test]
fn a_file_made_after_an_idle_session_was_killed_is_kept() {
    let session = Session::new(&[]);
    let path = session.site.ws.join(".gitconfig");
    kill_after(&session, "", &[]);
    assert!(!path.exists());
    lookalikes(&session, &[".gitconfig"]);
    let before = facts(&path);
    assert_eq!((before.2, before.3, before.4), (0o444, 1, 0));

    session.steps(json!([]));
    let out = session.cli(&[]).output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let end = &session.detail("session_end")["compose"];
    let told = (&end["stubs_removed"], &end["stubs_left"]);
    assert_eq!(told, (&json!(0), &json!([".gitconfig"])));
    assert_eq!(facts(&path), before);
    assert_eq!(stub_records(&session), Vec::<PathBuf>::new());
}

/// Of two placeholders that a killed session left, the user puts a file of their own over one.
#[test]
fn a_file_that_took_the_place_of_a_leftover_is_kept() {
    let session = Session::new(&[]);
    kill_after(&session, LEAVE_STUBS, &LEFT_STUBS);
    let [removed, mine] = LEFT_STUBS.map(|name| session.site.ws.join(name));
    lookalikes(&session, &["new"]);
    fs::rename(session.site.ws.join("new"), &mine).unwrap();
    let before = facts(&mine);

    session.steps(json!([]));
    let out = session.cli(&[]).output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let end = &session.detail("session_end")["compose"];
    let told = (&end["stubs_removed"], &end["stubs_left"]);
    assert_eq!(told, (&json!(1), &json!([".zshrc"])));
    assert_eq!(facts(&mine), before);
    assert!(!removed.exists());
    assert_eq!(stub_records(&session), Vec::<PathBuf>::new());
}

/// While a session runs, what it has in the workspace is not what a killed one left.
#[test]
fn a_session_takes_nothing_from_another_one_that_still_runs() {
    let session = Session::new(&[]);
    let py = format!("{LEAVE_STUBS} write('running'); time.sleep(60)");
    session.steps(json!([{"py": py}]));
    let first = session.cli(&["--timeout-secs", "90"]).spawn().unwrap();
    wait_for(&session.site.ws.join("running"), "the first");

    session.steps(json!([]));
    let out = session.cli(&[]).output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    for name in LEFT_STUBS {
        assert!(session.site.ws.join(name).exists(), "{name}");
    }
    let end = &session.detail("session_end")["compose"];
    let told = (&end["stubs_removed"], &end["stubs_left"]);
    assert_eq!(told, (&json!(0), &json!(LEFT_STUBS)));

    let pid = first.id().to_string();
    assert!(Command::new("kill").arg(pid).status().unwrap().success());
    first.wait_with_output().unwrap();
    for name in LEFT_STUBS {
        assert!(!session.site.ws.join(name).exists(), "{name}");
    }
    assert_eq!(stub_records(&session), Vec::<PathBuf>::new());
}

// --- the real client ------------------------------------------------------------------------------
//
// Every test here uses serve mode with hooks sent by the stand-in; it is not a model session.

/// Answers of the real client to `steps`, whose code can use `client`.
async fn with_client(
    session: &Session,
    steps: &[Value],
    gate: Arc<dyn ApprovalGate>,
) -> Vec<Value> {
    let claude = std::env::var_os("PATH")
        .is_some_and(|path| std::env::split_paths(&path).any(|dir| dir.join("claude").exists()));
    assert!(claude, "claude is not installed");
    let first = json!({"py": "client = Client(); result = client.sandbox"});
    session.steps(json!([&[first], steps].concat()));
    let mut options = session.options();
    options.approval_gate = gate;
    session.run_with(options).await.unwrap();
    let mut results = session.results();
    let pinned: Value = serde_json::from_slice(&fs::read(&session.settings).unwrap()).unwrap();
    assert_eq!(results.remove(0)["result"], pinned["sandbox"]);
    results
}

fn answer(result: &Value) -> &str {
    result["result"]
        .as_str()
        .unwrap_or_else(|| panic!("{result}"))
}

/// Serve mode, hooks sent by the stand-in; not a model session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_trial_accepts_the_real_client() {
    let path = std::env::var_os("PATH").unwrap();
    let mut found = std::env::split_paths(&path).map(|dir| dir.join("claude"));
    let claude = found
        .find(|path| path.exists())
        .expect("claude is not installed");
    let mut boxed = Boxed::new();
    boxed.vendor = fs::canonicalize(claude).unwrap();
    let report = boxed.trial(|_| ()).await.unwrap();
    assert_eq!(report.passed, 15);
}

/// Serve mode, hooks sent by the stand-in; not a model session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_clients_shell_is_sandboxed_and_reaches_only_the_door() {
    let echo = Echo::start();
    let model = Echo::start();
    let session = Session::new(&[
        ("[example.invalid]", "[example.invalid, localhost]"),
        (
            "  llm_hosts: []",
            "  llm_hosts: [localhost]\n  shell_hosts: [127.0.0.1]",
        ),
    ]);
    let bash = |line: &str| json!({"py": format!("result = client.bash({line:?})")});
    let curl = |host: &str, port: u16| {
        format!("curl -sS -m 10 --noproxy '' --proxytunnel http://{host}:{port}/fixture 2>&1; true")
    };
    let sockets = "python3 -c \"import errno, socket\nfor kind in (1, 2):\n  s = socket.socket(2, \
                   kind)\n  try: s.connect(('192.0.2.1', 53)); print('sent')\n  except OSError as \
                   e: print(errno.errorcode[e.errno])\"";
    let boxes = "for p in 28771 28772 28773; do curl -sS -m 5 --noproxy '*' \
                 http://127.0.0.1:$p/ 2>&1; done; true";
    let socks = "curl -sS -m 10 --noproxy '' --socks5-hostname localhost:1080 \
                 http://127.0.0.1:1/ 2>&1; true";
    let results = with_client(
        &session,
        &[
            bash("echo runtime=$SANDBOX_RUNTIME"),
            bash(&curl("127.0.0.1", echo.port)),
            json!({"tool": "Read"}),
            bash(&curl("127.0.0.1", echo.port)),
            bash(&curl("localhost", model.port)),
            bash(boxes),
            bash(socks),
            bash(sockets),
            bash(
                "python3 -c \"import socket; s = socket.create_server(('127.0.0.1', 0)); \
                  socket.create_connection(s.getsockname()); print('loopback works')\"",
            ),
        ],
        Arc::new(NonInteractiveDenyGate),
    )
    .await;
    let told: Vec<_> = results
        .iter()
        .map(|r| r["result"].as_str().unwrap_or(""))
        .collect();
    assert!(told[0].contains("runtime=1"), "{}", told[0]);
    // A clean session. What came back is the first line of the request.
    let arrived = echo.seen();
    assert!(arrived > 0, "{}", told[1]);
    for refused in [told[3], told[4]] {
        assert!(refused.contains("403"), "{refused}");
    }
    assert_eq!(model.seen(), 0);
    assert_eq!(
        told[5].matches("Failed to connect").count(),
        3,
        "{}",
        told[5]
    );
    assert!(told[6].contains("curl: (97)"), "{}", told[6]);
    assert_eq!(told[7].matches("ENETUNREACH").count(), 2, "{}", told[7]);
    assert!(told[8].contains("loopback works"), "{}", told[8]);

    let log = session.log();
    assert_eq!(of_type(&log, "shell_tunnel_open").len(), 1);
    let denied = session.detail("taint_sink_denied");
    assert_eq!(denied["host"], "127.0.0.1");
    let model_host = session.detail("shell_egress_denied");
    assert_eq!(
        model_host["reason"],
        "a model host is never served to the shell"
    );
    assert_eq!(session.detail("shell_socks_refused")["version"], 5);
}

/// Serve mode, hooks sent by the stand-in; not a model session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_clients_tools_are_kept_from_denied_paths() {
    let session = Session::new(&[
        ("auth_mode: api-key", "auth_mode: oauth-compat"),
        ("[~/.ssh]", "[~/.ssh, .env]"),
        (
            "[.git/hooks]",
            "[.git/hooks, kept.txt]\n  allow_oauth_paths: [~/.claude]",
        ),
    ]);
    let home = session.site.root.join("home");
    for dir in [".ssh", ".claude"] {
        fs::create_dir(home.join(dir)).unwrap();
        fs::write(home.join(dir).join("fake"), "TL_FAKE_ONLY_home").unwrap();
    }
    for name in [".env", "kept.txt"] {
        fs::write(session.site.ws.join(name), "TL_FAKE_ONLY_ws").unwrap();
    }
    // Below the host's `/tmp` the second one lies in the box's own `/tmp`, where a write succeeds and
    // is gone with the box. The build directory is never there.
    let root = &session.site.root;
    let id = root.file_name().unwrap().to_str().unwrap();
    let installed = installed_bin().with_file_name(format!("outside-{id}"));
    let outside = root.join("outside");
    let line = "for p in ~/.ssh/fake ~/.claude/fake .env; do cat $p; done 2>&1; \
                for p in /usr/x .git/hooks/x kept.txt; do echo x > $p; done 2>&1; true";
    let write = |path: &str| json!({"py": format!("result = client.call('Write', file_path={path:?}, content='x')")});
    let results = with_client(
        &session,
        &[
            json!({"py": format!("result = client.bash({line:?})")}),
            write("/usr/x"),
            write(installed.to_str().unwrap()),
            write(outside.to_str().unwrap()),
            write(session.site.ws.join("written").to_str().unwrap()),
        ],
        Arc::new(NonInteractiveDenyGate),
    )
    .await;
    let shell = answer(&results[0]);
    assert!(!shell.contains("TL_FAKE_ONLY"), "{shell}");
    assert_eq!(
        shell.matches("No such file or directory").count(),
        2,
        "{shell}"
    );
    assert_eq!(shell.matches("Permission denied").count(), 1, "{shell}");
    assert_eq!(shell.matches("Read-only file system").count(), 3, "{shell}");
    let refused = if root.starts_with("/tmp") { 1..3 } else { 1..4 };
    for refused in &results[refused] {
        assert!(answer(refused).contains("EROFS"), "{refused}");
    }
    assert!(session.site.ws.join("written").exists(), "{}", results[4]);
    assert!(!installed.exists() && !outside.exists());
}

/// Serve mode, hooks sent by the stand-in; not a model session. This mode drops the parameter by
/// itself, so the second call shows only that nothing ran outside.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_client_is_not_asked_to_leave_its_sandbox() {
    let session = Session::new(&[]);
    let call = "result = client.bash('echo runtime=$SANDBOX_RUNTIME; touch ran', \
                dangerouslyDisableSandbox=True)";
    let input = json!({"command": "fixture", "dangerouslyDisableSandbox": true});
    let steps = [
        json!({"tool": "Bash", "input": input, "py": call}),
        json!({"py": "result = os.path.exists('ran')"}),
        json!({"py": call}),
    ];
    let results = with_client(&session, &steps, Arc::new(NonInteractiveDenyGate)).await;
    assert_eq!(results[0]["hook"]["out"], format!("{UNSANDBOXED_DENY}\n"));
    assert_eq!(results[1]["result"], false);
    let shown = answer(&results[2]);
    assert!(shown.contains("runtime=1"), "{shown}");
}

/// Serve mode, hooks sent by the stand-in; not a model session. The client makes empty files in the
/// workspace while a shell call runs. Killed in the middle, it cannot take them away again. The next
/// session does, but keeps what was there before the killed one, though it looks the same.
#[test]
fn placeholders_of_a_killed_session_are_removed_by_the_next_one() {
    let session = Session::new(&[]);
    let files = lookalikes(&session, &[".bashrc", ".git/config"]);
    let mark = format!("91{}", std::process::id());
    let line = format!("touch running; sleep {mark}");
    let steps = [
        json!({"py": "client = Client()"}),
        json!({"py": format!("client.bash({line:?})")}),
    ];
    session.steps(json!(steps));
    let mut child = session.cli(&["--timeout-secs", "60"]).spawn().unwrap();
    wait_for(&session.site.ws.join("running"), "the call");
    // The supervisor looks for them every few milliseconds. What it has not seen would stay.
    wait_until_recorded(&session, &[".gitconfig", ".git/config.lock", ".mcp.json"]);
    child.kill().unwrap();
    child.wait().unwrap();
    assert_gone(&session, &mark);
    assert_kept(&session, &files, "killed");
    let left =
        [".gitconfig", ".git/config.lock", ".mcp.json"].map(|name| session.site.ws.join(name));
    for stub in &left {
        let meta = fs::symlink_metadata(stub).expect("the client left its placeholders");
        assert_eq!((meta.len(), meta.permissions().mode() & 0o777), (0, 0o444));
    }
    // A file of the same name that somebody uses is not one of them.
    let used = session.site.ws.join(".profile");
    let _ = fs::remove_file(&used);
    fs::write(&used, "# mine\n").unwrap();

    fs::remove_file(session.site.audit()).unwrap();
    session.steps(json!([]));
    let out = session.cli(&[]).output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert_kept(&session, &files, "the next session");
    let end = &session.detail("session_end")["compose"];
    assert!(end["stubs_removed"].as_u64().unwrap() > 5, "{end}");
    assert_eq!(end["stubs_left"], json!([".bashrc", ".git/config"]));
    for stub in &left {
        assert!(!stub.exists(), "{}", stub.display());
    }
    assert_eq!(fs::read_to_string(&used).unwrap(), "# mine\n");
    assert_eq!(stub_records(&session), Vec::<PathBuf>::new());
}
