//! Compose mode, `--sandbox-mode compose-bwrap`: who may ask for it, what refuses it, and that a
//! session without it is what it always was.
//!
//! Everything here is offline. Every secret is fake and every listener is a socket of this
//! process. A missing tool is a failure, not a skipped test.
#![cfg(target_os = "linux")]

use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{SocketAddr, UnixListener};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tempfile::TempDir;

use taintlock::audit::{verify_audit_log, AuditLogger};
use taintlock::compose::{
    box_path, check_tmpdir, BoxDir, BoxRequest, BoxSpec, ComposeTools, ProjectDir, Trial,
    TrialReport, TRIAL_LIMIT,
};
use taintlock::config::Config;
use taintlock::hook_adapter::Fault;
use taintlock::hook_guard;
use taintlock::hook_policy::HookVendor;
use taintlock::ipc::{IpcHandle, IpcServer};
use taintlock::ptywrap::run_in_pty_with_scrubber;
use taintlock::scrubber::ScrubRuleSet;
use taintlock::taint::{GateClosure, NonInteractiveDenyGate, TaintEngine};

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

impl Site {
    fn new() -> Self {
        let mut builder = tempfile::Builder::new();
        let dir = builder.prefix("").rand_bytes(4).tempdir().unwrap();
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
        let dir = self.root.join("hooks/compose");
        fs::create_dir(&dir).unwrap();
        let mut emit = self.cli("hook-config");
        emit.args(["emit", "--vendor", "claude", "--compose-sandbox"]);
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

/// Everything about the launch is right, except that the box does not exist yet.
#[test]
fn a_complete_launch_is_still_refused() {
    let site = Site::new();
    let [manifest, settings] = site.emit_compose();
    let hooks = ["--require-hooks", "claude", "--hook-manifest", &manifest];
    let command = [site.program.to_str().unwrap(), "--settings", &settings];
    let out = site.run(&[&COMPOSE[..], &hooks].concat(), &command);
    site.assert_refused("run", &out, "not available in this build");
    // Settings for another policy are found first.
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

        let session = site.root.join("t/taintlock-sess-0123456789abcdef");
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
            vendor: &self.site.program,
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

#[test]
fn only_the_workspace_and_the_temporary_directory_can_be_written() {
    let boxed = Boxed::new();
    let outside = boxed.site.root.join("x");
    let session = boxed.session.join("x");
    let seen = boxed.python(
        r#"
refused = ["/usr/x", "/etc/x", "/x", "/run/x", "/var/x"] + sys.argv[1:3]
refused += [".git/hooks/pre-commit", ".claude/settings.json", ".claude/x"]
allowed = ["written", os.environ["TMPDIR"] + "/written", "/tmp/written"]
print(json.dumps([[told(write, path) for path in paths] for paths in (refused, allowed)]))"#,
        &[&outside, &session],
    );
    assert_eq!(seen, json!([vec!["EROFS"; 10], vec!["ok"; 3]]));
    assert!(boxed.site.ws.join("written").exists());
    assert!(boxed.session.join("tmp/written").exists());
    assert!(!outside.exists() && !session.exists());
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
