//! Compose mode, `--sandbox-mode compose-bwrap`: who may ask for it, what refuses it, and that a
//! session without it is what it always was.
//!
//! Everything here is offline. Every secret is fake and every listener is a socket of this
//! process. A missing tool is a failure, not a skipped test.
#![cfg(target_os = "linux")]

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::{json, Value};
use tempfile::TempDir;

use taintlock::audit::{verify_audit_log, AuditLogger};
use taintlock::config::Config;
use taintlock::hook_adapter::Fault;
use taintlock::hook_guard;
use taintlock::hook_policy::HookVendor;
use taintlock::ipc::{IpcHandle, IpcServer};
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
        let dir = builder.prefix("t").rand_bytes(4).tempdir().unwrap();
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
