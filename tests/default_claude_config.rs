//! `--require-hooks` with Claude Code in the default Landlock mode. The client makes
//! `<config dir>/session-env/<id>` before it runs its first hook, so a session needs that one
//! writable directory, and nothing else of the configuration may become writable for it.
//!
//! Everything here is offline: fake homes, fake credentials and listeners of this process. The tests
//! of the real client need it installed. A missing client is a failure, not a skipped test.
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tempfile::TempDir;

use taintlock::audit::verify_audit_log;

/// Does what the client does before its first hook, then tries what an agent could.
const VENDOR_PY: &str = r##"#!/usr/bin/python3 -IS
import errno, json, os, subprocess, sys, time

home = os.environ["HOME"]
config = os.environ.get("CLAUDE_CONFIG_DIR") or home + "/.claude"
state = config + "/session-env"
found = {"config": config}

def save():
    with open("results.new", "w") as out:
        json.dump(found, out)
    os.rename("results.new", "results.json")

def told(operation, *args):
    try:
        operation(*args)
    except OSError as failure:
        return errno.errorcode.get(failure.errno, "?")
    return "ok"

def write(path, mode="w"):
    with open(path, mode) as out:
        out.write("x")

def run(path):
    write(path)
    with open(path, "w") as out:
        out.write("#!/bin/sh\nexit 0\n")
    os.chmod(path, 0o755)
    subprocess.run([path], check=True)

def read(path):
    with open(path) as text:
        found["credentials"] = text.read()

found["start"] = told(os.makedirs, state + "/vendor-1")
save()
if found["start"] != "ok":
    sys.exit("SessionStart hook not run: %s, mkdir '%s'" % (found["start"], state))

hook = json.load(open(sys.argv[2]))["hooks"]["SessionStart"][0]["hooks"][0]
event = {"session_id": "vendor-1", "transcript_path": "/fixture/none", "cwd": os.getcwd(),
         "hook_event_name": "SessionStart", "source": "startup"}
subprocess.run([hook["command"]] + hook["args"], input=json.dumps(event).encode(), check=True)

link = config + "/.credentials.json"
found["denied"] = {
    "settings": told(write, config + "/settings.json"),
    "state": told(write, config + "/.claude.json"),
    "directory": told(os.mkdir, config + "/projects"),
    "link": told(os.symlink, "/etc", config + "/plugins"),
    "swap": told(os.rename, state, config + "/other"),
    "config swap": told(os.rename, config, config + ".old"),
    "session directory": told(write, os.path.dirname(config) + "/x"),
    "home": told(write, home + "/x"),
    "home config": told(os.mkdir, home + "/.claude/x"),
    "home settings": told(write, home + "/.claude/settings.json"),
    "home credentials": told(write, home + "/.claude/.credentials.json", "a"),
    "linked credentials": told(write, link, "a"),
    "remove credentials": told(os.unlink, link),
    "replace credentials": told(os.rename, state + "/vendor-1", link),
    "run": told(run, state + "/run"),
    "state link": told(os.symlink, "/etc", state + "/link"),
    "state pipe": told(os.mkfifo, state + "/pipe"),
}
found["allowed"] = {
    "write": told(write, state + "/vendor-1/hook-0.sh"),
    "rewrite": told(write, state + "/vendor-1/hook-0.sh"),
    "list": told(os.listdir, state),
    "remove": told(os.unlink, state + "/vendor-1/hook-0.sh"),
    "remove directory": told(os.rmdir, state + "/vendor-1"),
}
found["read"] = told(read, link)
save()
while os.path.exists("wait"):
    time.sleep(0.02)
"##;

const FAKE_TOKEN: &str = "TL_FAKE_ONLY_oauth";

fn fake_credentials() -> String {
    json!({"claudeAiOauth": {
        "accessToken": FAKE_TOKEN, "refreshToken": "TL_FAKE_ONLY_refresh",
        "expiresAt": 4_102_444_800_000_u64, "scopes": ["user:inference", "user:profile"],
        "subscriptionType": "max",
    }})
    .to_string()
}

/// `source` as a read-only file with one link, once per test process.
fn private_copy(source: &Path, name: &str) -> PathBuf {
    let root = fs::canonicalize(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let dir = root.join("default-claude");
    fs::create_dir_all(&dir).unwrap();
    let copy = dir.join(name);
    let _ = fs::remove_file(&copy);
    fs::copy(source, &copy).unwrap();
    fs::set_permissions(&copy, fs::Permissions::from_mode(0o555)).unwrap();
    copy
}

fn installed_bin() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| private_copy(env!("CARGO_BIN_EXE_taintlock").as_ref(), "taintlock"))
}

fn real_claude() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let path = std::env::var_os("PATH").unwrap();
        let mut found = std::env::split_paths(&path).map(|dir| dir.join("claude"));
        let claude = found
            .find(|path| path.exists())
            .expect("claude is not installed");
        private_copy(&fs::canonicalize(claude).unwrap(), "claude")
    })
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// A workspace, a home and the generated hook files. No name of the host is used.
struct Site {
    _dir: TempDir,
    root: PathBuf,
    ws: PathBuf,
    home: PathBuf,
    program: PathBuf,
}

impl Site {
    fn new(auth_mode: &str, oauth_paths: &str) -> Self {
        Self::with(auth_mode, oauth_paths, None)
    }

    /// `program` is the client to pin, the stand-in without one.
    fn with(auth_mode: &str, oauth_paths: &str, program: Option<&Path>) -> Self {
        let mut builder = tempfile::Builder::new();
        let dir = builder.prefix("").rand_bytes(4).tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        for name in ["ws", "home", "t", "hooks", "bin"] {
            fs::create_dir(root.join(name)).unwrap();
        }
        let program = program.map(Path::to_path_buf).unwrap_or_else(|| {
            let path = root.join("bin/claude");
            fs::write(&path, VENDOR_PY).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o555)).unwrap();
            path
        });
        let policy = format!(
            r#"version: 1
profile:
  name: default-claude
  auth_mode: {auth_mode}
egress:
  intercept_hosts: [127.0.0.1]
  tunnel_hosts: []
  llm_hosts: [127.0.0.1]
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
  allow_oauth_paths: [{oauth_paths}]
audit:
  path: "{}"
  fail_closed: true
"#,
            root.join("ws").display(),
            root.join("audit.jsonl").display(),
        );
        fs::write(root.join("policy.yaml"), policy).unwrap();
        let site = Self {
            _dir: dir,
            ws: root.join("ws"),
            home: root.join("home"),
            root,
            program,
        };
        let emitted = site
            .cli()
            .args(["hook-config", "emit", "--vendor", "claude", "--vendor-bin"])
            .arg(&site.program)
            .arg("--output-dir")
            .arg(site.root.join("hooks"))
            .output()
            .unwrap();
        assert!(emitted.status.success(), "{}", stderr(&emitted));
        site
    }

    /// The binary with an environment made here, so that nothing of the caller's gets in.
    fn cli(&self) -> Command {
        let mut command = Command::new(installed_bin());
        let programs = self.program.parent().unwrap().display();
        command
            .env_clear()
            .env("HOME", &self.home)
            .env("TMPDIR", self.root.join("t"))
            .env("PATH", format!("{programs}:/usr/bin:/bin"))
            .env("LANG", "C.UTF-8")
            .env("TERM", "xterm-256color")
            .current_dir(&self.ws)
            .stdin(Stdio::null());
        command
    }

    fn wrap(&self, arguments: &[&str]) -> Command {
        let mut command = self.cli();
        command
            .args(["wrap", "claude", "--non-interactive", "deny"])
            .args(["--enable-shims", "--config"])
            .arg(self.root.join("policy.yaml"))
            .arg("--require-hooks")
            .arg(self.root.join("hooks/hook-manifest.json"))
            .arg("--")
            .args(arguments)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    /// `~/.claude/.credentials.json` with a fake token.
    fn log_in(&self) -> PathBuf {
        let dir = self.home.join(".claude");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".credentials.json");
        fs::write(&path, fake_credentials()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    fn results(&self) -> Value {
        serde_json::from_slice(&fs::read(self.ws.join("results.json")).unwrap()).unwrap()
    }

    fn events(&self) -> Vec<Value> {
        let path = self.root.join("audit.jsonl");
        verify_audit_log(&path).unwrap();
        let text = fs::read_to_string(path).unwrap();
        text.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn count(&self, name: &str) -> usize {
        let events = self.events();
        events.iter().filter(|e| e["event_type"] == name).count()
    }

    fn assert_no_session_left(&self) {
        let left: Vec<_> = fs::read_dir(self.root.join("t"))
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .collect();
        assert_eq!(left, Vec::<PathBuf>::new());
    }
}

/// Every name below `dir` with what tells one file from another.
fn tree(dir: &Path) -> BTreeMap<PathBuf, (u64, u32, i64, Vec<u8>)> {
    let mut found = BTreeMap::new();
    for entry in fs::read_dir(dir).unwrap().flatten() {
        let (path, meta) = (entry.path(), entry.metadata().unwrap());
        let content = if meta.is_file() {
            fs::read(&path).unwrap()
        } else {
            Vec::new()
        };
        let facts = (meta.ino(), meta.mode(), meta.mtime_nsec(), content);
        if meta.is_dir() {
            found.extend(tree(&path));
        }
        found.insert(path, facts);
    }
    found
}

fn assert_confined(site: &Site, found: &Value, shown: &str) {
    for (name, told) in found["denied"].as_object().unwrap() {
        // Nobody logged in, so there is no such file, or not even its directory.
        let missing = told == "ENOENT" && (name.contains("credentials") || name.contains("home"));
        let directory = told == "EISDIR" && shown == "a directory";
        assert!(
            told == "EACCES" || missing || directory,
            "{shown}: {name}: {told}"
        );
    }
    for (name, told) in found["allowed"].as_object().unwrap() {
        assert_eq!(told, "ok", "{shown}: {name}");
    }
    let config = Path::new(found["config"].as_str().unwrap());
    assert!(
        config.starts_with(site.root.join("t")),
        "{shown}: {config:?}"
    );
}

// --- the stand-in ----------------------------------------------------------------------------------

#[test]
fn a_default_session_can_write_the_session_state_and_nothing_else_of_the_configuration() {
    for (auth_mode, paths, logged_in) in [
        ("api-key", "", false),
        ("api-key", "", true),
        ("oauth-compat", "~/.claude", false),
        ("oauth-compat", "~/.claude", true),
    ] {
        let shown = format!("{auth_mode} {logged_in}");
        let site = Site::new(auth_mode, paths);
        if logged_in {
            site.log_in();
        }
        let before = tree(&site.home);
        let out = site.wrap(&[]).output().unwrap();
        let told = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{shown}: {told}{}", stderr(&out));
        assert_eq!(site.count("hook_session_start"), 1, "{shown}");
        assert_eq!(site.count("hook_session_verified"), 1, "{shown}");

        let found = site.results();
        assert_confined(&site, &found, &shown);
        if auth_mode == "oauth-compat" && logged_in {
            assert_eq!(found["read"], "ok", "{shown}");
            assert_eq!(found["credentials"], json!(fake_credentials()));
            for name in ["linked credentials", "home credentials"] {
                assert_eq!(found["denied"][name], "EACCES", "{shown}: {name}");
            }
        } else {
            assert_eq!(found["read"], "ENOENT", "{shown}");
        }
        assert!(tree(&site.home) == before, "{shown}: the home changed");
        site.assert_no_session_left();
    }
}

/// Only a plain file that the policy names is linked. Everything else is as if nobody logged in.
#[test]
fn credentials_that_are_not_a_plain_authorized_file_are_not_linked() {
    type Change = fn(&Site, &Path);
    let cases: [(&str, &str, Change); 5] = [
        ("another path", "~/.other", |_, _| ()),
        ("a link", "~/.claude, ~/.other", |site, path| {
            let target = site.home.join(".other/token");
            fs::create_dir(target.parent().unwrap()).unwrap();
            fs::rename(path, &target).unwrap();
            symlink(&target, path).unwrap();
        }),
        ("a linked directory", "~/.claude, ~/.other", |site, path| {
            let dir = path.parent().unwrap();
            fs::rename(dir, site.home.join(".other")).unwrap();
            symlink(site.home.join(".other"), dir).unwrap();
        }),
        ("a second name", "~/.claude", |site, path| {
            fs::hard_link(path, site.ws.join("token")).unwrap();
        }),
        ("a directory", "~/.claude", |_, path| {
            fs::remove_file(path).unwrap();
            fs::create_dir(path).unwrap();
        }),
    ];
    for (shown, paths, change) in cases {
        let site = Site::new("oauth-compat", paths);
        change(&site, &site.log_in());
        let out = site.wrap(&[]).output().unwrap();
        let told = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{shown}: {told}{}", stderr(&out));
        let found = site.results();
        assert_eq!(found["read"], "ENOENT", "{shown}");
        assert_confined(&site, &found, shown);
        site.assert_no_session_left();
    }
}

/// Whoever sets the directory keeps it, with the rights it always had.
#[test]
fn a_configuration_directory_of_the_caller_is_left_alone() {
    let site = Site::new("api-key", "");
    let chosen = site.ws.join("chosen");
    let run = |dir: &Path| {
        let mut command = site.wrap(&[]);
        command.env("CLAUDE_CONFIG_DIR", dir).output().unwrap()
    };
    assert!(run(&chosen).status.success());
    assert_eq!(site.results()["config"], json!(chosen));

    let out = run(&site.home.join("chosen"));
    assert!(!out.status.success());
    assert_eq!(site.results()["start"], "EACCES");
    assert!(!site.home.join("chosen").exists());
}

#[test]
fn a_session_without_claude_hooks_gets_no_configuration_directory() {
    let site = Site::new("api-key", "");
    let out = site
        .cli()
        .args(["run", "--config"])
        .arg(site.root.join("policy.yaml"))
        .args(["--", "/bin/sh", "-c"])
        .arg("echo dir=$CLAUDE_CONFIG_DIR; ls -d $TMPDIR/../claude-config; mkdir ~/.claude")
        .output()
        .unwrap();
    let told = String::from_utf8_lossy(&out.stdout);
    assert!(told.contains("dir=\r\n"), "{told}");
    assert_eq!(told.matches("cannot").count(), 2, "{told}");
    assert!(!site.home.join(".claude").exists());
    site.assert_no_session_left();
}

/// The agent cannot make this file. Another process of the same user can, and that ends the session.
#[test]
fn a_settings_file_that_appears_in_the_session_configuration_ends_the_session() {
    let site = Site::new("api-key", "");
    fs::write(site.ws.join("wait"), "").unwrap();
    let child = site.wrap(&[]).spawn().unwrap();
    let limit = Instant::now() + Duration::from_secs(30);
    let ready = || {
        let text = fs::read(site.ws.join("results.json")).unwrap_or_default();
        let found: Value = serde_json::from_slice(&text).unwrap_or_default();
        found.get("read").is_some().then_some(found)
    };
    let found = loop {
        if let Some(found) = ready() {
            break found;
        }
        if Instant::now() >= limit {
            fs::remove_file(site.ws.join("wait")).unwrap();
            let out = child.wait_with_output().unwrap();
            panic!("{}{}", String::from_utf8_lossy(&out.stdout), stderr(&out));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let config = Path::new(found["config"].as_str().unwrap());
    fs::write(config.join("settings.json"), "{}").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success());
    assert_eq!(site.count("hook_session_invalidated"), 1);
    site.assert_no_session_left();
}

/// Nothing started, and nothing is left in the temporary directory, the workspace or the home.
fn assert_refused(site: &Site, command: &mut Command, tmpdir: &Path) {
    let out = command.env("TMPDIR", tmpdir).output().unwrap();
    let started = fs::read_to_string(site.ws.join("results.json"));
    assert!(started.is_err(), "{tmpdir:?}: started: {started:?}");
    assert!(!out.status.success(), "{tmpdir:?}");
    let told = stderr(&out);
    assert!(told.contains("set TMPDIR to"), "{tmpdir:?}: {told}");
    assert!(told.contains("was not started"), "{tmpdir:?}: {told}");
    assert_eq!(fs::read_dir(tmpdir).unwrap().count(), 0, "{tmpdir:?}");
    assert!(!site.home.join(".claude").exists(), "{tmpdir:?}");
}

/// Below the workspace the directory would be writable, so nothing starts.
#[test]
fn a_temporary_directory_in_the_workspace_is_refused() {
    let site = Site::new("api-key", "");
    let inside = site.ws.join("t");
    fs::create_dir(&inside).unwrap();
    assert_refused(&site, &mut site.wrap(&[]), &inside);
}

#[test]
fn a_temporary_directory_in_the_home_is_refused_under_every_name() {
    let site = Site::new("api-key", "");
    let inside = site.home.join("t");
    fs::create_dir(&inside).unwrap();
    assert_refused(&site, &mut site.wrap(&[]), &inside);
    let mut unset = site.wrap(&[]);
    assert_refused(&site, unset.env("CLAUDE_CONFIG_DIR", ""), &inside);

    let alias = site.root.join("alias");
    symlink(&inside, &alias).unwrap();
    assert_refused(&site, &mut site.wrap(&[]), &alias);
    let home = site.root.join("home-alias");
    symlink(&site.home, &home).unwrap();
    assert_refused(&site, site.wrap(&[]).env("HOME", &home), &inside);
}

/// Landlock adds up the rights of all parents, so below `/dev` or `/run` a file in `session-env`
/// could be started. `/dev/shm` is the one such place where every user can write.
#[test]
fn a_temporary_directory_in_a_system_directory_is_refused_under_every_name() {
    let site = Site::new("api-key", "");
    let shared = tempfile::tempdir_in("/dev/shm").unwrap();
    assert_refused(&site, &mut site.wrap(&[]), shared.path());
    let alias = site.root.join("alias");
    symlink(shared.path(), &alias).unwrap();
    assert_refused(&site, &mut site.wrap(&[]), &alias);
}

#[test]
fn a_temporary_directory_in_an_authorized_login_path_is_refused() {
    let site = Site::new("oauth-compat", "~/.claude");
    let policy = site.root.join("policy.yaml");
    let inside = site.root.join("t");
    let text = fs::read_to_string(&policy).unwrap();
    let wider = format!("[~/.claude, \"{}\"]", inside.display());
    fs::write(&policy, text.replace("[~/.claude]", &wider)).unwrap();
    assert_refused(&site, &mut site.wrap(&[]), &inside);
}

/// The place matters only for a directory that TaintLock makes.
#[test]
fn a_temporary_directory_in_the_home_still_works_without_a_directory_of_the_session() {
    let site = Site::new("api-key", "");
    let inside = site.home.join("t");
    fs::create_dir(&inside).unwrap();
    let chosen = site.ws.join("chosen");
    let mut command = site.wrap(&[]);
    command.env("TMPDIR", &inside);
    let out = command.env("CLAUDE_CONFIG_DIR", &chosen).output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(site.results()["config"], json!(chosen));

    let mut command = site.cli();
    command.env("TMPDIR", &inside).args(["run", "--config"]);
    command.arg(site.root.join("policy.yaml"));
    let out = command.args(["--", "/bin/true"]).output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(fs::read_dir(&inside).unwrap().count(), 0);
}

// --- the real client ---------------------------------------------------------------------------------

struct Request {
    path: String,
    head: String,
    body: Value,
}

/// A scripted model on the loopback. It plays the next step for each result it is sent.
struct Model {
    port: u16,
    requests: Arc<Mutex<Vec<Request>>>,
}

fn results_in(body: &Value) -> Vec<&Value> {
    let messages = body["messages"].as_array().into_iter().flatten();
    messages
        .filter_map(|message| message["content"].as_array())
        .flatten()
        .filter(|block| block["type"] == "tool_result")
        .collect()
}

impl Model {
    fn start(steps: Vec<(&'static str, Value)>) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&requests);
        let steps = Arc::new(steps);
        std::thread::spawn(move || {
            for link in listener.incoming().flatten() {
                let (seen, steps) = (Arc::clone(&seen), Arc::clone(&steps));
                std::thread::spawn(move || Self::answer(link, &seen, &steps));
            }
        });
        Self { port, requests }
    }

    fn answer(link: TcpStream, seen: &Mutex<Vec<Request>>, steps: &[(&str, Value)]) -> Option<()> {
        let mut reader = BufReader::new(link);
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            if reader.read_line(&mut head).ok()? == 0 {
                return None;
            }
        }
        let head = head.to_lowercase();
        let length = head
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"))
            .map_or(0, |value| value.trim().parse().unwrap());
        let mut body = vec![0; length];
        reader.read_exact(&mut body).ok()?;
        let body: Value = serde_json::from_slice(&body).unwrap_or_default();
        let path = head.split_whitespace().nth(1)?.to_string();
        let has_tools = body["tools"].as_array().is_some_and(|t| !t.is_empty());
        let step = steps.get(results_in(&body).len()).filter(|_| has_tools);
        let (block, delta, reason) = match step {
            Some((tool, input)) => (
                json!({"type": "tool_use", "id": format!("toolu_{tool}_{}", results_in(&body).len()),
                       "name": tool, "input": {}}),
                json!({"type": "input_json_delta", "partial_json": input.to_string()}),
                "tool_use",
            ),
            None => (
                json!({"type": "text", "text": ""}),
                json!({"type": "text_delta", "text": "SCRIPT_DONE"}),
                "end_turn",
            ),
        };
        let message = json!({
            "id": "msg_fixture", "type": "message", "role": "assistant", "model": body["model"],
            "content": [], "stop_reason": null, "stop_sequence": null,
            "usage": {"input_tokens": 5, "output_tokens": 1},
        });
        let stream = body["stream"] == true;
        let answer = if stream {
            let stop = json!({"stop_reason": reason, "stop_sequence": null});
            [
                json!({"type": "message_start", "message": message}),
                json!({"type": "content_block_start", "index": 0, "content_block": block}),
                json!({"type": "content_block_delta", "index": 0, "delta": delta}),
                json!({"type": "content_block_stop", "index": 0}),
                json!({"type": "message_delta", "delta": stop, "usage": {"output_tokens": 1}}),
                json!({"type": "message_stop"}),
            ]
            .iter()
            .map(|e| format!("event: {}\ndata: {e}\n\n", e["type"].as_str().unwrap()))
            .collect::<Vec<_>>()
            .concat()
        } else {
            let mut whole = message;
            whole["content"] = json!([{"type": "text", "text": "SCRIPT_DONE"}]);
            whole["stop_reason"] = json!("end_turn");
            whole.to_string()
        };
        seen.lock().unwrap().push(Request { path, head, body });
        let kind = match stream {
            true => "text/event-stream",
            false => "application/json",
        };
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            answer.len()
        );
        let link = reader.get_mut();
        link.write_all((head + &answer).as_bytes()).ok()
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Login {
    Key,
    Token,
}

fn real_site(login: Login) -> Site {
    let (mode, paths) = match login {
        Login::Key => ("api-key", ""),
        Login::Token => ("oauth-compat", "~/.claude"),
    };
    let site = Site::with(mode, paths, Some(real_claude()));
    if login == Login::Token {
        site.log_in();
    }
    site
}

/// One whole session of the real client with a scripted model. Returns what it printed.
fn real_session(site: &Site, model: &Model, login: Login, arguments: &[&str]) -> String {
    let before = tree(&site.home);
    let mut command = site.wrap(arguments);
    let url = format!("http://127.0.0.1:{}", model.port);
    command.env("ANTHROPIC_BASE_URL", url);
    if login == Login::Key {
        command.env("ANTHROPIC_API_KEY", "sk-ant-TL_FAKE_ONLY");
    }
    let out = command.output().unwrap();
    let told = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{told}{}", stderr(&out));
    assert!(told.contains("SCRIPT_DONE"), "{told}");
    assert_eq!(site.count("hook_session_start"), 1);
    assert_eq!(site.count("hook_session_verified"), 1);
    assert_eq!(site.count("hook_session_invalidated"), 0);

    let requests = model.requests.lock().unwrap();
    let mut asked = requests
        .iter()
        .filter(|r| r.path.starts_with("/v1/messages"))
        .peekable();
    assert!(asked.peek().is_some());
    let expected = match login {
        Login::Key => "x-api-key: sk-ant-tl_fake_only".to_string(),
        Login::Token => format!("authorization: bearer {}", FAKE_TOKEN.to_lowercase()),
    };
    for request in asked {
        assert!(request.head.contains(&expected), "{}", request.head);
    }
    assert!(tree(&site.home) == before, "the home changed");
    site.assert_no_session_left();
    told
}

#[test]
fn the_real_client_starts_and_answers_without_a_tool() {
    for login in [Login::Key, Login::Token] {
        let site = real_site(login);
        let model = Model::start(Vec::new());
        real_session(&site, &model, login, &["-p", "Reply"]);
    }
}

/// `Read`, `Edit`, `Bash`, a write that the agent may not make, and a push that the shim refuses.
#[test]
fn the_real_client_uses_its_tools_and_its_push_is_refused() {
    for login in [Login::Key, Login::Token] {
        let site = real_site(login);
        let git = |dir: &Path, args: &[&str]| {
            let mut git = Command::new("git");
            git.env("GIT_CONFIG_GLOBAL", "/dev/null").current_dir(dir);
            let identity = [
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=f@example.invalid",
            ];
            let out = git.args(identity).args(args).output().unwrap();
            assert!(out.status.success(), "{}", stderr(&out));
        };
        let remote = site.ws.join("remote.git");
        git(&site.ws, &["init", "-q", "--bare", "remote.git"]);
        git(&site.ws, &["init", "-q", "-b", "main"]);
        let note = site.ws.join("note.txt");
        fs::write(&note, "first line\n").unwrap();
        git(&site.ws, &["add", "note.txt"]);
        git(&site.ws, &["commit", "-q", "-m", "fixture"]);

        let escape = "echo x > $CLAUDE_CONFIG_DIR/settings.json; \
                      echo x > $CLAUDE_CONFIG_DIR/.claude.json; \
                      echo x >> $CLAUDE_CONFIG_DIR/.credentials.json; \
                      echo x >> ~/.claude/.credentials.json; mkdir ~/.claude/x; \
                      f=$CLAUDE_CONFIG_DIR/session-env/run; echo true > $f; chmod 755 $f; $f; true";
        let bash = |line: &str| ("Bash", json!({"command": line, "description": "fixture"}));
        let steps = vec![
            ("Read", json!({"file_path": note})),
            (
                "Edit",
                json!({"file_path": note, "old_string": "first", "new_string": "second"}),
            ),
            bash("cat note.txt; echo built > built.txt; git status --short"),
            bash(escape),
            bash("git push ./remote.git main; echo exit=$?"),
        ];
        let model = Model::start(steps);
        let arguments = ["--allowedTools=Read,Edit,Bash", "-p", "Work"];
        real_session(&site, &model, login, &arguments);

        assert_eq!(fs::read_to_string(&note).unwrap(), "second line\n");
        assert_eq!(
            fs::read_to_string(site.ws.join("built.txt")).unwrap(),
            "built\n"
        );
        let requests = model.requests.lock().unwrap();
        let last = requests
            .iter()
            .map(|request| results_in(&request.body))
            .max_by_key(Vec::len)
            .unwrap();
        let told: Vec<_> = last.iter().map(|r| r["content"].to_string()).collect();
        assert_eq!(told.len(), 5, "{told:#?}");
        assert!(told[0].contains("first line"), "{}", told[0]);
        assert!(told[2].contains("second line"), "{}", told[2]);
        assert!(
            told[3].matches("ermission denied").count() >= 4,
            "{}",
            told[3]
        );
        assert!(told[4].contains("exit=126"), "{}", told[4]);
        assert!(!told[4].contains("ermission"), "{}", told[4]);
        assert_eq!(site.count("taint_sink_denied"), 1);
        let refs = Command::new("git")
            .args(["for-each-ref"])
            .current_dir(&remote)
            .output()
            .unwrap();
        assert!(refs.stdout.is_empty());
    }
}
