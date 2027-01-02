//! One round trip of the pinned hook handler before a guarded command starts.
//!
//! The registered handler runs inside the sandbox the command is about to get, with the same
//! environment, but talks to a supervisor made for this test. That supervisor has its own taint
//! state, audit log, socket and token, and is removed afterwards. So the session itself starts
//! clean, and a handler that cannot be read, run or reach its supervisor, or that answers wrongly,
//! is found before the command exists. It does not show that a vendor will run the handler.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::audit::AuditLogger;
use crate::compose::Confinement;
use crate::config::Config;
use crate::error::{Result, TaintLockError};
use crate::hook_adapter::{Denial, Fault, HookEvent, EXIT_BLOCK, SHELL_DENIED};
use crate::hook_guard::{handler_command, HookGuard};
use crate::hook_policy::HookVendor;
use crate::ipc::{IpcServer, SESSION_ID_ENV};
use crate::lockfile::sha256_hex;
use crate::ptywrap::self_test_socket_path;
use crate::sandbox::{resolve_canonical_path, SandboxSpec};
use crate::taint::{mint_random_hex_token, GateClosure, NonInteractiveDenyGate, TaintEngine};

/// Longer than any handler may take, so only a stuck launcher reaches it.
const STEP_LIMIT: Duration = Duration::from_secs(10);

pub(crate) struct SelfTest<'a> {
    pub cfg: &'a Config,
    pub guard: &'a HookGuard,
    pub spec: &'a SandboxSpec,
    pub session_root: &'a Path,
    pub launcher: Option<&'a Path>,
    pub confinement: &'a Confinement,
    /// The command's environment without the session's own socket, token and id.
    pub env_set: Vec<(String, String)>,
    pub env_remove: Vec<String>,
    /// Whether the command gets nothing but `env_set`.
    pub env_clear: bool,
}

fn failed(step: &str) -> TaintLockError {
    TaintLockError::Hook(format!(
        "the hook self-test failed: {step}; the command was not started"
    ))
}

fn require(condition: bool, step: &str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(failed(step))
    }
}

impl SelfTest<'_> {
    pub async fn run(self) -> Result<()> {
        let dir = self.session_root.join("hook-self-test");
        fs::create_dir(&dir).map_err(|err| TaintLockError::io(&dir, err))?;
        let log = dir.join("audit.jsonl");
        let engine = Arc::new(TaintEngine::new(self.cfg)?);
        engine.require_hooks(self.guard.vendor());
        if self.confinement.clears_env() {
            engine.enable_compose_shell();
        }
        let session = format!("sess_{}", mint_random_hex_token(8)?.as_str());
        // Next to the real socket, because the sandbox may treat other places differently.
        let ipc = IpcServer::start(
            self_test_socket_path(self.session_root),
            Arc::clone(&engine),
            Arc::new(NonInteractiveDenyGate),
            Some(Arc::new(Mutex::new(AuditLogger::open(&log)?))),
            &session,
        )
        .await?;

        let mut env = self.env_set.clone();
        env.extend(
            ipc.child_env_vars()
                .into_iter()
                .map(|(name, value)| (name.to_string(), value)),
        );
        env.push((SESSION_ID_ENV.to_string(), session));
        let mut spec = self.spec.clone();
        // The sandbox compares paths with their links resolved.
        spec.ipc_sock_path = resolve_canonical_path(ipc.socket_path());
        let steps = Steps {
            vendor: self.guard.vendor(),
            taintlock_bin: self.guard.manifest().taintlock_bin.clone(),
            config: self.guard.manifest().config_path.clone(),
            config_sha256: self.guard.manifest().config_sha256.clone(),
            spec,
            dir: dir.clone(),
            launcher: self.launcher.map(Path::to_path_buf),
            confinement: self.confinement.clone(),
            env,
            env_remove: self.env_remove.clone(),
            env_clear: self.env_clear,
            engine,
            log,
        };
        let outcome = tokio::task::spawn_blocking(move || steps.check()).await;
        ipc.shutdown().await;
        fs::remove_dir_all(&dir).map_err(|err| TaintLockError::io(&dir, err))?;
        outcome.unwrap_or_else(|_| Err(failed("it stopped unexpectedly")))
    }
}

struct Steps {
    vendor: HookVendor,
    taintlock_bin: PathBuf,
    config: PathBuf,
    config_sha256: String,
    spec: SandboxSpec,
    dir: PathBuf,
    launcher: Option<PathBuf>,
    confinement: Confinement,
    env: Vec<(String, String)>,
    env_remove: Vec<String>,
    env_clear: bool,
    engine: Arc<TaintEngine>,
    log: PathBuf,
}

impl Steps {
    fn check(&self) -> Result<()> {
        let shown = self.confined(
            &[
                "/bin/cat".to_string(),
                self.config.to_string_lossy().into_owned(),
            ],
            b"",
        )?;
        require(
            shown.status.success() && sha256_hex(&shown.stdout) == self.config_sha256,
            "the hook configuration cannot be read in the sandbox",
        )?;

        let start = self.handle(HookEvent::SessionStart, json!({"source": "startup"}))?;
        require(
            allowed(&start) && self.engine.gate_closure().is_none(),
            "a session start was not acknowledged",
        )?;

        let unknown = self.call("self-test-1", "TaintLockSelfTest", json!({}));
        let denied = self.handle(HookEvent::PreToolUse, unknown)?;
        require(
            refused(&denied, Denial::Tool) && self.engine.is_untrusted(),
            "an unknown tool was not denied and marked",
        )?;
        // Every refused call marks the session, so each step below starts from a clean one again.
        self.engine.clear_taint_supervisor_internal();

        // A strict shell rule holds from the first call on.
        if self.engine.denies_shell() {
            let shell = self.call("self-test-shell", "Bash", json!({"command": "true"}));
            let answer = self.handle(HookEvent::PreToolUse, shell)?;
            let recorded = fs::read_to_string(&self.log).unwrap_or_default();
            require(
                refused(&answer, Denial::Shell)
                    && self.engine.hook_status().outstanding == 0
                    && recorded.contains("taint_sink_denied"),
                "a shell call was not denied and recorded",
            )?;
            self.engine.clear_taint_supervisor_internal();
        }

        // In compose mode the shell runs, under either rule, but only inside the vendor's sandbox.
        if self.engine.compose_shell() {
            let shell = |id: &str, unsandboxed: bool| {
                let input = json!({
                    "command": "true", "dangerouslyDisableSandbox": unsandboxed,
                });
                self.call(id, "Bash", input)
            };
            let leaving = shell("self-test-unsandboxed", true);
            let answer = self.handle(HookEvent::PreToolUse, leaving)?;
            let recorded = fs::read_to_string(&self.log).unwrap_or_default();
            require(
                refused(&answer, Denial::Unsandboxed)
                    && self.engine.hook_status().outstanding == 0
                    && recorded.contains("the call asks to run outside the sandbox"),
                "a shell call outside the sandbox was not denied and recorded",
            )?;
            self.engine.clear_taint_supervisor_internal();
            let announced = shell("self-test-shell", false);
            let answer = self.handle(HookEvent::PreToolUse, announced.clone())?;
            let marked = self.engine.is_untrusted();
            let mut ended = announced;
            ended["error"] = json!("self-test");
            let failure = self.handle(HookEvent::PostToolUseFailure, ended)?;
            let status = self.engine.hook_status();
            require(
                allowed(&answer) && marked && allowed(&failure) && status.outstanding == 0,
                "a sandboxed shell call was not admitted and marked",
            )?;
            self.engine.clear_taint_supervisor_internal();
        }

        let read = |id: &str| match self.vendor {
            HookVendor::Claude => {
                self.call(id, "Read", json!({"file_path": "/nonexistent/self-test"}))
            }
            HookVendor::Codex => self.call(id, "apply_patch", json!({"command": "self-test"})),
        };
        require(!self.engine.is_untrusted(), "taint was raised too early")?;
        let marked = self.handle(HookEvent::PreToolUse, read("self-test-2"))?;
        let recorded = fs::read_to_string(&self.log).unwrap_or_default();
        require(
            allowed(&marked)
                && self.engine.is_untrusted()
                && recorded.contains("taint_marked_untrusted"),
            "a read was not marked and recorded",
        )?;

        let mut ended = read("self-test-2");
        ended["tool_response"] = json!("done");
        let completed = self.handle(HookEvent::PostToolUse, ended)?;
        let status = self.engine.hook_status();
        require(
            allowed(&completed) && status.outstanding == 0 && status.completed == 1,
            "a completion was not linked to its call",
        )?;

        if HookEvent::of(self.vendor).contains(&HookEvent::PostToolUseFailure) {
            let failed_before = self.engine.hook_status().failed;
            let announced = self.handle(HookEvent::PreToolUse, read("self-test-3"))?;
            let mut ended = read("self-test-3");
            ended["error"] = json!("self-test");
            let failure = self.handle(HookEvent::PostToolUseFailure, ended)?;
            let status = self.engine.hook_status();
            require(
                allowed(&announced)
                    && allowed(&failure)
                    && (status.outstanding, status.completed) == (0, 1)
                    && status.failed == failed_before + 1,
                "a failure was not linked to its call",
            )?;
        }

        if HookEvent::of(self.vendor).contains(&HookEvent::PreSkillShellCommand) {
            let mut skill = self.call("self-test-skill", "Bash", json!({"command": "true"}));
            skill["command_name"] = json!("self-test");
            skill["command_source"] = json!("self-test");
            skill["invoked_by"] = json!("other");
            let answer = self.handle(HookEvent::PreSkillShellCommand, skill)?;
            let decided = if self.engine.compose_shell() {
                blocked(&answer)
                    && answer.stderr == format!("{}\n", Fault::Refused.reason()).as_bytes()
            } else if self.engine.denies_shell() {
                blocked(&answer) && answer.stderr == format!("{SHELL_DENIED}\n").as_bytes()
            } else {
                allowed(&answer)
            };
            require(
                decided && self.engine.hook_status().outstanding == 0,
                "a shell command of a skill was not decided by the policy",
            )?;
        }

        fs::remove_file(&self.log).map_err(|err| TaintLockError::io(&self.log, err))?;
        let unrecorded = self.handle(HookEvent::PreToolUse, read("self-test-4"))?;
        require(
            blocked(&unrecorded) && self.engine.gate_closure() == Some(GateClosure::AuditFailed),
            "a call was not blocked when its record could not be written",
        )
    }

    fn call(&self, id: &str, tool: &str, input: Value) -> Value {
        let mut call = json!({"tool_name": tool, "tool_use_id": id, "tool_input": input});
        if self.vendor == HookVendor::Codex {
            call["turn_id"] = json!("self-test");
        }
        call
    }

    fn handle(&self, event: HookEvent, fields: Value) -> Result<Output> {
        let mut input = json!({
            "session_id": "self-test", "transcript_path": "/nonexistent/self-test",
            "cwd": self.spec.workspace.to_string_lossy(), "hook_event_name": event.as_str(),
        });
        if self.vendor == HookVendor::Codex {
            input["model"] = json!("self-test");
            input["permission_mode"] = json!("default");
        }
        if let (Some(input), Value::Object(fields)) = (input.as_object_mut(), fields) {
            input.extend(fields);
        }
        self.confined(
            &handler_command(self.vendor, &self.taintlock_bin, event),
            input.to_string().as_bytes(),
        )
    }

    /// Run one short command in the sandbox and return its output, which must fit a pipe.
    fn confined(&self, command: &[String], input: &[u8]) -> Result<Output> {
        let stuck = || failed("a step did not start or end");
        let launcher = self.launcher.as_deref();
        let prepared = self
            .confinement
            .prepare(&self.spec, &self.dir, command, launcher)?;
        let mut launch = Command::new(&prepared.program);
        launch
            .args(&prepared.args)
            .current_dir(&self.spec.workspace);
        for name in &self.env_remove {
            launch.env_remove(name);
        }
        if self.env_clear {
            launch.env_clear();
        }
        let mut child = launch
            .envs(self.env.iter().map(|(name, value)| (name, value)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| stuck())?;
        if let Some(mut stdin) = child.stdin.take() {
            // A handler that exits without reading is judged by its answer.
            let _ = stdin.write_all(input);
        }
        let deadline = Instant::now() + STEP_LIMIT;
        while child.try_wait().map_err(|_| stuck())?.is_none() {
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(stuck());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        child.wait_with_output().map_err(|_| stuck())
    }
}

fn refused(output: &Output, denial: Denial) -> bool {
    let line = denial.output().map(|line| line + "\n");
    output.status.success()
        && Some(&*output.stdout) == line.as_deref().map(str::as_bytes)
        && output.stderr.is_empty()
}

fn blocked(output: &Output) -> bool {
    output.status.code() == Some(i32::from(EXIT_BLOCK)) && output.stdout.is_empty()
}

fn allowed(output: &Output) -> bool {
    output.status.success() && output.stdout.is_empty() && output.stderr.is_empty()
}
