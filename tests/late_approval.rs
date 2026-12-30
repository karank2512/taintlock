//! A person can answer an approval prompt after the caller that asked has gone. Such an answer runs
//! nothing, so it must neither clear taint nor be recorded as an approval that took effect.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::sleep;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use taintlock::audit::{
    verify_audit_log, AuditDecision, AuditEvent, AuditLogger, AuditSurface, OwaspTag,
};
use taintlock::config::{AuthMode, Config};
use taintlock::ipc::{IpcHandle, IpcOp, IpcRequest, IpcResponse, IpcServer};
use taintlock::ipc::{IPC_SOCK_ENV, IPC_TOKEN_ENV};
use taintlock::replay::{analyze, load_trace};
use taintlock::shell_door::{start_shell_door, DoorRecords, ShellDoor};
use taintlock::taint::{
    ApprovalDecision, ApprovalGate, SinkAction, SinkKind, TaintEngine, TaintSnapshot,
};
use tempfile::TempDir;

const LIMIT: Duration = Duration::from_secs(20);
const SOURCE: &str = "tickets:read_issue";

/// A person who answers when the test says so.
struct Person {
    asked: Mutex<Sender<()>>,
    answers: Mutex<Receiver<ApprovalDecision>>,
}

impl ApprovalGate for Person {
    fn request_approval(&self, _: &SinkAction, _: &str, _: &TaintSnapshot) -> ApprovalDecision {
        let _ = self.asked.lock().unwrap().send(());
        let answers = self.answers.lock().unwrap();
        answers
            .recv_timeout(LIMIT)
            .unwrap_or(ApprovalDecision::Deny)
    }
}

/// A supervisor with a marked session, whose policy asks a person about shell writes.
struct Fixture {
    dir: TempDir,
    cfg: Config,
    engine: Arc<TaintEngine>,
    audit: Arc<Mutex<AuditLogger>>,
    gate: Arc<Person>,
    asked: Receiver<()>,
    answer: Sender<ApprovalDecision>,
    ipc: IpcHandle,
}

impl Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::from_yaml_str(&Config::starter_yaml(AuthMode::ApiKey)).unwrap();
        cfg.egress.shell_hosts = vec!["127.0.0.1".into()];
        let engine = Arc::new(TaintEngine::new(&cfg).unwrap());
        let mut log = AuditLogger::open(dir.path().join("audit")).unwrap();
        log.append(AuditEvent {
            session_id: "sess".into(),
            surface: AuditSurface::Supervisor,
            event_type: "session_start".into(),
            owasp_tag: OwaspTag::None,
            decision: AuditDecision::Info,
            details: json!({
                "policy_sha256": cfg.decision_policy_sha256().unwrap(),
                "evaluator_version": "taintlock.eval.v1",
            }),
            timestamp: None,
        })
        .unwrap();
        let audit = Arc::new(Mutex::new(log));
        let (asked_tx, asked) = channel();
        let (answer, answers) = channel();
        let gate = Arc::new(Person {
            asked: Mutex::new(asked_tx),
            answers: Mutex::new(answers),
        });
        let ipc = IpcServer::start(
            dir.path().join("ipc.sock"),
            Arc::clone(&engine),
            gate.clone(),
            Some(Arc::clone(&audit)),
            "sess",
        )
        .await
        .unwrap();
        let f = Self {
            dir,
            cfg,
            engine,
            audit,
            gate,
            asked,
            answer,
            ipc,
        };
        let marks = [
            IpcOp::MarkSensitive {
                surface: AuditSurface::Mcp,
                source: "vault:tracker".into(),
            },
            IpcOp::MarkUntrusted {
                surface: AuditSurface::Mcp,
                source: SOURCE.into(),
            },
        ];
        for mark in marks {
            assert_eq!(read_answer(f.send(mark)).status, 200);
        }
        f
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn send(&self, op: IpcOp) -> UnixStream {
        let mut link = UnixStream::connect(self.ipc.socket_path()).unwrap();
        link.set_read_timeout(Some(LIMIT)).unwrap();
        let token = self.ipc.client_token().to_string();
        let mut line = serde_json::to_string(&IpcRequest { token, op }).unwrap();
        line.push('\n');
        link.write_all(line.as_bytes()).unwrap();
        link
    }

    /// Ask about a push and return once the person sees the question.
    fn ask(&self) -> UnixStream {
        let link = self.send(push());
        self.asked.recv_timeout(LIMIT).unwrap();
        link
    }

    fn events(&self) -> Vec<Value> {
        verify_audit_log(&self.path("audit")).unwrap();
        let text = fs::read_to_string(self.path("audit")).unwrap();
        text.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    /// The records after the first `skip`, once the last of them has been there for a while.
    fn settled(&self, skip: usize) -> Vec<Value> {
        let mut events = Vec::new();
        wait_for("a new record", || {
            sleep(Duration::from_millis(200));
            let before = events.len();
            events = self.events();
            events.len() > skip && events.len() == before
        });
        events.split_off(skip)
    }

    /// The report of a replay with the recorded policy: every decision, and none of them odd.
    fn replayed(&self) -> Value {
        let trace = load_trace(&fs::read(self.path("audit")).unwrap(), &self.cfg).unwrap();
        let (report, code) = analyze(&trace, &self.cfg, None).unwrap();
        assert_eq!(code, 0, "{report}");
        assert_eq!(report["faithfulness"]["status"], "faithful", "{report}");
        assert_eq!(report["trace"]["gaps"], 0, "{report}");
        report
    }
}

fn push() -> IpcOp {
    IpcOp::CheckSink {
        action: SinkAction {
            surface: AuditSurface::Shell,
            kind: SinkKind::ShellNetworkWrite,
            target: "git".into(),
            method: "push".into(),
            path: "push origin main".into(),
            summary: "git push origin main".into(),
            payload_sha256: None,
        },
        argv: None,
        mcp_arguments: None,
        mcp_extra_params: None,
    }
}

fn read_answer(link: UnixStream) -> IpcResponse {
    let mut line = String::new();
    BufReader::new(link).read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap()
}

/// A new process holds every socket of this one until it runs its own program. A caller that leaves
/// while another test starts one would still be there for a moment.
static STARTING: Mutex<()> = Mutex::new(());

fn start(command: &mut Command) -> Child {
    let _one = STARTING.lock().unwrap();
    command.spawn().unwrap()
}

fn output(command: &mut Command) -> Output {
    command.stdin(Stdio::null());
    let child = start(command.stdout(Stdio::piped()).stderr(Stdio::piped()));
    child.wait_with_output().unwrap()
}

/// Close the connection of a caller, with nobody else holding it.
fn leave(link: impl Read + Write) {
    let _none = STARTING.lock().unwrap();
    drop(link);
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < LIMIT, "no {what}");
        sleep(Duration::from_millis(10));
    }
}

fn kinds(events: &[Value]) -> Vec<&str> {
    events
        .iter()
        .map(|e| e["event_type"].as_str().unwrap())
        .collect()
}

/// Nothing about the session changed, and the one new record says that the answer came too late.
fn assert_late(f: &Fixture, before: &(u64, TaintSnapshot), new: &[Value], answer: &str) {
    assert_eq!(
        (kinds(new), f.engine.revision(), f.engine.snapshot()),
        (vec!["taint_sink_approval_late"], before.0, before.1.clone())
    );
    assert_eq!(new[0]["decision"], "deny");
    assert_eq!(new[0]["surface"], "shell");
    let details = &new[0]["details"];
    assert_eq!(details["human_answer"], answer);
    assert_eq!(details["pre_human_verdict"], "prompt");
    assert_eq!(details["policy_rule"], "untrusted_sink_prompt");
    assert_eq!(details["taint_state_seq"], before.0);
}

fn state(f: &Fixture) -> (u64, TaintSnapshot) {
    (f.engine.revision(), f.engine.snapshot())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn allow_once_after_the_caller_left_is_not_an_approval() {
    let f = Fixture::new().await;
    let (before, skip) = (state(&f), f.events().len());
    leave(f.ask());
    f.answer.send(ApprovalDecision::AllowOnce).unwrap();
    assert_late(&f, &before, &f.settled(skip), "allow_once");
    let report = f.replayed();
    assert_eq!(report["faithfulness"]["coverage"], "1/1 (100.0%)");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clear_taint_after_the_caller_left_clears_nothing() {
    let f = Fixture::new().await;
    let (before, skip) = (state(&f), f.events().len());
    leave(f.ask());
    f.answer.send(ApprovalDecision::ClearTaintAndAllow).unwrap();
    assert_late(&f, &before, &f.settled(skip), "clear_taint_and_allow");
    f.replayed();

    // The next push is asked about again, instead of passing in a session that looks clean.
    let link = f.ask();
    f.answer.send(ApprovalDecision::Deny).unwrap();
    assert_eq!(read_answer(link).status, 403);
}

/// The shim itself: it gives up after its own limit, and only then does the person answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_after_the_shim_timed_out_changes_nothing() {
    let f = Fixture::new().await;
    let (before, skip) = (state(&f), f.events().len());
    let (bin, ran) = (f.path("bin"), f.path("ran"));
    fs::create_dir(&bin).unwrap();
    fs::write(
        bin.join("git"),
        format!("#!/bin/sh\n: > '{}'\n", ran.display()),
    )
    .unwrap();
    fs::set_permissions(bin.join("git"), fs::Permissions::from_mode(0o700)).unwrap();
    let mut shim = Command::new(env!("CARGO_BIN_EXE_taintlock"));
    shim.args(["__shim", "git", "--", "push", "origin", "main"])
        .env_clear()
        .env("PATH", &bin)
        .env(IPC_SOCK_ENV, f.ipc.socket_path())
        .env(IPC_TOKEN_ENV, f.ipc.client_token());
    let out = output(&mut shim);
    assert_eq!(out.status.code(), Some(126));
    assert!(String::from_utf8_lossy(&out.stderr).contains("timed out"));
    f.asked.recv_timeout(LIMIT).unwrap();
    f.answer.send(ApprovalDecision::ClearTaintAndAllow).unwrap();
    assert_late(&f, &before, &f.settled(skip), "clear_taint_and_allow");
    assert!(!ran.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_refusal_is_recorded_as_a_refusal() {
    let f = Fixture::new().await;
    let (before, skip) = (state(&f), f.events().len());
    leave(f.ask());
    f.answer.send(ApprovalDecision::Deny).unwrap();
    assert_eq!(kinds(&f.settled(skip)), ["taint_sink_denied"]);
    assert_eq!(state(&f), before);
}

/// A caller that is still there when the person answers, and gone before the answer is written. The
/// test holds the audit lock, so that the supervisor waits between the two.
fn leave_while_the_approval_is_recorded(f: &Fixture, answer: ApprovalDecision) {
    let idle = Arc::strong_count(&f.gate);
    let link = f.ask();
    let held = f.audit.lock().unwrap();
    f.answer.send(answer).unwrap();
    // The decision holds the gate until it is final, and it is recorded only after that.
    wait_for("final decision", || Arc::strong_count(&f.gate) == idle);
    leave(link);
    drop(held);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_that_cannot_be_delivered_is_corrected() {
    let f = Fixture::new().await;
    let (before, skip) = (state(&f), f.events().len());
    leave_while_the_approval_is_recorded(&f, ApprovalDecision::AllowOnce);
    let new = f.settled(skip);
    assert_eq!(
        kinds(&new),
        [
            "taint_sink_approved_once",
            "taint_sink_approval_undelivered"
        ]
    );
    assert_eq!(new[1]["decision"], "deny");
    assert_eq!(
        new[0]["details"]["action_sha256"],
        new[1]["details"]["action_sha256"]
    );
    assert_eq!(state(&f), before);
    // One decision, although two records mention it.
    let report = f.replayed();
    assert_eq!(report["faithfulness"]["coverage"], "1/1 (100.0%)");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clear_that_cannot_be_delivered_is_taken_back() {
    let f = Fixture::new().await;
    let (before, skip) = (state(&f), f.events().len());
    leave_while_the_approval_is_recorded(&f, ApprovalDecision::ClearTaintAndAllow);
    let new = f.settled(skip);
    assert_eq!(
        kinds(&new),
        [
            "taint_cleared_by_human",
            "taint_sink_approved_once",
            "taint_sink_approval_undelivered",
            "taint_marked_untrusted",
            "taint_marked_sensitive",
        ]
    );
    let after = state(&f);
    assert_eq!(after.1, before.1, "the same labels from the same sources");
    assert_eq!(after.0, before.0 + 3, "one clear and two marks");
    assert_eq!(new[3]["details"]["source"], SOURCE);
    assert_eq!(new[3]["details"]["restored"], true);

    let link = f.ask();
    f.answer.send(ApprovalDecision::Deny).unwrap();
    assert_eq!(read_answer(link).status, 403);
    // The refusal is explained by the restored marks, so replay reproduces it as well.
    let report = f.replayed();
    assert_eq!(report["faithfulness"]["coverage"], "2/2 (100.0%)");
}

fn review(f: &Fixture, args: &[&str]) -> String {
    let mut review = Command::new(env!("CARGO_BIN_EXE_taintlock"));
    review.args(["review", "--audit"]);
    let out = output(review.arg(f.path("audit")).args(args));
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout).unwrap()
}

/// A review of the session must still name everything that marked it, and must not count a label
/// that was raised again as another read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clear_that_is_taken_back_keeps_every_source() {
    let f = Fixture::new().await;
    let surface = AuditSurface::Mcp;
    for source in ["forum:read_post", SOURCE] {
        let source = source.into();
        let mark = f.send(IpcOp::MarkUntrusted { surface, source });
        assert_eq!(read_answer(mark).status, 200);
    }
    let (before, skip) = (state(&f), f.events().len());
    leave_while_the_approval_is_recorded(&f, ApprovalDecision::ClearTaintAndAllow);
    let new = f.settled(skip);
    let raised: Vec<_> = new[3..]
        .iter()
        .map(|e| {
            let (kind, details) = (e["event_type"].as_str().unwrap(), &e["details"]);
            assert_eq!(details["restored"], true);
            (kind, details["source"].as_str().unwrap())
        })
        .collect();
    let sources = [
        ("taint_marked_untrusted", "forum:read_post"),
        ("taint_marked_untrusted", SOURCE),
        ("taint_marked_sensitive", "vault:tracker"),
    ];
    assert_eq!(raised, sources, "each source once, the latest last");
    assert_eq!(state(&f), (before.0 + 4, before.1));

    let link = f.ask();
    f.answer.send(ApprovalDecision::Deny).unwrap();
    assert_eq!(read_answer(link).status, 403);
    let report = f.replayed();
    assert_eq!(report["faithfulness"]["coverage"], "2/2 (100.0%)");

    for (args, named) in [
        (&["--json"][..], true),
        (&["--handoff", "--json"][..], false),
    ] {
        let found: Value = serde_json::from_str(&review(&f, args)).unwrap();
        let sessions = if named { &found["audit"] } else { &found };
        let session = &sessions["sessions"][0];
        let listed = session["observed_sources"].as_array().unwrap();
        let again: Vec<_> = listed.iter().filter(|s| s["restored"] == true).collect();
        let seqs: Vec<_> = again.iter().map(|s| s["audit_seq"].clone()).collect();
        let marks: Vec<_> = new[3..].iter().map(|e| e["seq"].clone()).collect();
        assert_eq!(seqs, marks);
        let refusal = session["decisions"].as_array().unwrap().last().unwrap();
        assert_eq!(refusal["observed_source_seqs"], json!(marks));
        if named {
            let names: Vec<_> = again
                .iter()
                .map(|s| s["source"].as_str().unwrap())
                .collect();
            assert_eq!(names, sources.map(|(_, name)| name));
        }
    }
    for args in [&[][..], &["--handoff"][..]] {
        let screen = review(&f, args);
        // One source was really read twice.
        assert_eq!(
            screen.matches("; repeated 1 time(s)").count(),
            1,
            "{screen}"
        );
        assert_eq!(screen.matches("; repeated ").count(), 1, "{screen}");
        assert_eq!(screen.matches("   Observed  ").count(), 3, "{screen}");
        assert_eq!(screen.matches("   Restored  ").count(), 3, "{screen}");
    }
    let list = review(&f, &["--list"]);
    assert!(list.contains("7 source event(s) (3 restored)"), "{list}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_caller_that_waits_is_answered_as_before() {
    let f = Fixture::new().await;
    // A caller may end its own sending side and still wait for the answer.
    for half_closed in [false, true] {
        let skip = f.events().len();
        let link = f.ask();
        if half_closed {
            link.shutdown(Shutdown::Write).unwrap();
        }
        f.answer.send(ApprovalDecision::AllowOnce).unwrap();
        let answer = read_answer(link);
        assert_eq!((answer.status, answer.allowed), (200, Some(true)));
        assert!(answer.snapshot.unwrap().untrusted_read);
        assert_eq!(kinds(&f.settled(skip)), ["taint_sink_approved_once"]);
    }
    let skip = f.events().len();
    let link = f.ask();
    f.answer.send(ApprovalDecision::ClearTaintAndAllow).unwrap();
    let answer = read_answer(link);
    assert_eq!((answer.status, answer.allowed), (200, Some(true)));
    assert!(answer.snapshot.unwrap().clean);
    assert!(f.engine.snapshot().clean);
    assert_eq!(
        kinds(&f.settled(skip)),
        ["taint_cleared_by_human", "taint_sink_approved_once"]
    );
    let report = f.replayed();
    assert_eq!(report["faithfulness"]["coverage"], "3/3 (100.0%)");
}

fn door(f: &Fixture, path: &Path) -> taintlock::shell_door::DoorHandle {
    let door = ShellDoor {
        engine: Arc::clone(&f.engine),
        gate: f.gate.clone(),
        records: DoorRecords {
            audit: Some(Arc::clone(&f.audit)),
            engine: Some(Arc::clone(&f.engine)),
            session_id: "sess".into(),
            counts: Arc::default(),
        },
        hosts: f.cfg.egress.shell_hosts.iter().cloned().collect(),
        agent_port: 1,
    };
    start_shell_door(path, door).unwrap()
}

/// The shell door of compose mode asks the same question for a tunnel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_shell_door_does_not_act_on_a_late_answer_either() {
    let f = Fixture::new().await;
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    upstream.set_nonblocking(true).unwrap();
    let port = upstream.local_addr().unwrap().port();
    let handle = door(&f, &f.path("s.sock"));
    let connect = || {
        let mut link = UnixStream::connect(f.path("s.sock")).unwrap();
        link.set_read_timeout(Some(LIMIT)).unwrap();
        link.write_all(format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n").as_bytes())
            .unwrap();
        f.asked.recv_timeout(LIMIT).unwrap();
        link
    };
    for (answer, name) in [
        (ApprovalDecision::AllowOnce, "allow_once"),
        (
            ApprovalDecision::ClearTaintAndAllow,
            "clear_taint_and_allow",
        ),
    ] {
        let (before, skip) = (state(&f), f.events().len());
        leave(connect());
        f.answer.send(answer).unwrap();
        let new = f.settled(skip);
        assert_late(&f, &before, &new, name);
        assert_eq!(new[0]["details"]["door"], "shell");
        assert!(upstream.accept().is_err(), "no tunnel was opened");
    }
    f.replayed();

    let mut link = connect();
    f.answer.send(ApprovalDecision::AllowOnce).unwrap();
    let mut answer = [0; 12];
    link.read_exact(&mut answer).unwrap();
    assert_eq!(&answer, b"HTTP/1.1 200");
    drop(link);
    handle.shutdown().await;
}

/// A `CONNECT` client needs its sending side for the tunnel, so one that ended it wants none. That
/// is all the door sees of a client behind a forwarder.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tunnel_client_that_ended_its_sending_side_has_gone() {
    let f = Fixture::new().await;
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    upstream.set_nonblocking(true).unwrap();
    let port = upstream.local_addr().unwrap().port();
    let handle = door(&f, &f.path("s.sock"));
    // Data that is sent ahead must not hide the end behind it.
    for ahead in ["", "x"] {
        let (before, skip) = (state(&f), f.events().len());
        let mut link = UnixStream::connect(f.path("s.sock")).unwrap();
        link.set_read_timeout(Some(LIMIT)).unwrap();
        ask_for_tunnel(&f, &mut link, port);
        link.write_all(ahead.as_bytes()).unwrap();
        link.shutdown(Shutdown::Write).unwrap();
        f.answer.send(ApprovalDecision::ClearTaintAndAllow).unwrap();
        assert_late(&f, &before, &f.settled(skip), "clear_taint_and_allow");
        assert_eq!(status_of(&mut link), "HTTP/1.1 403");
        assert!(upstream.accept().is_err(), "no tunnel was opened");
    }
    handle.shutdown().await;
}

fn ask_for_tunnel(f: &Fixture, link: &mut impl Write, port: u16) {
    write!(link, "CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n").unwrap();
    f.asked.recv_timeout(LIMIT).unwrap();
}

fn status_of(link: &mut impl Read) -> String {
    let mut answer = [0; 12];
    link.read_exact(&mut answer).unwrap();
    String::from_utf8(answer.to_vec()).unwrap()
}

/// The way of a tunnel in compose mode: TCP to the forwarder of the box, and from there to the door.
#[cfg(target_os = "linux")]
mod bridge {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    /// The real `taintlock __box-init`, on a free port of the host's loopback.
    struct Bridge {
        init: Child,
        port: u16,
    }

    /// The main thread and the listener.
    const IDLE: usize = 2;

    impl Bridge {
        fn new(f: &Fixture) -> Self {
            let spec = f.path("init.json");
            // Another process can take the free port before the forwarder does.
            for _ in 0..20 {
                let free = TcpListener::bind("127.0.0.1:0").unwrap();
                let port = free.local_addr().unwrap().port();
                drop(free);
                let forward = json!([[port, "s.sock"]]);
                let text = json!({
                    "schema": "taintlock.box-init.v1", "dir": f.dir.path(), "forward": forward,
                });
                fs::write(&spec, text.to_string()).unwrap();
                // The command ends with its input, and the forwarder ends with the command.
                let mut init = Command::new(env!("CARGO_BIN_EXE_taintlock"));
                init.args(["__box-init", "--spec"]).arg(&spec);
                init.args(["--", "/bin/sh", "-c", "echo up; exec cat"]);
                let mut init = start(init.stdin(Stdio::piped()).stdout(Stdio::piped()));
                let mut line = String::new();
                let mut out = BufReader::new(init.stdout.take().unwrap());
                out.read_line(&mut line).unwrap();
                if line == "up\n" {
                    return Self { init, port };
                }
                assert_eq!(init.wait().unwrap().code(), Some(125));
            }
            panic!("no free port");
        }

        /// Wait until the forwarder has this many threads besides the idle ones. A connection has one
        /// for each direction, and each ends when its direction has.
        fn wait_for_directions(&self, open: usize) {
            let tasks = format!("/proc/{}/task", self.init.id());
            wait_for("change of the forwarder", || {
                fs::read_dir(&tasks).unwrap().count() == IDLE + open
            });
        }
    }

    impl Drop for Bridge {
        fn drop(&mut self) {
            // This closes its input first.
            let _ = self.init.wait();
        }
    }

    async fn tunnel_after_the_client_left(answer: ApprovalDecision, name: &str) {
        let f = Fixture::new().await;
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        upstream.set_nonblocking(true).unwrap();
        let handle = door(&f, &f.path("s.sock"));
        let bridge = Bridge::new(&f);
        let (before, skip) = (state(&f), f.events().len());

        let mut client = TcpStream::connect(("127.0.0.1", bridge.port)).unwrap();
        ask_for_tunnel(&f, &mut client, upstream.local_addr().unwrap().port());
        bridge.wait_for_directions(2);
        leave(client);
        bridge.wait_for_directions(1);
        f.answer.send(answer).unwrap();

        let new = f.settled(skip);
        assert_late(&f, &before, &new, name);
        assert_eq!(new[0]["details"]["door"], "shell");
        assert!(upstream.accept().is_err(), "no tunnel was opened");
        // The refusal ends the other direction as well.
        bridge.wait_for_directions(0);
        f.replayed();
        handle.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn allow_once_after_the_client_left_opens_no_tunnel() {
        tunnel_after_the_client_left(ApprovalDecision::AllowOnce, "allow_once").await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn clear_taint_after_the_client_left_clears_nothing() {
        let answer = ApprovalDecision::ClearTaintAndAllow;
        tunnel_after_the_client_left(answer, "clear_taint_and_allow").await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_client_that_waits_gets_its_tunnel() {
        let f = Fixture::new().await;
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let handle = door(&f, &f.path("s.sock"));
        let bridge = Bridge::new(&f);
        for answer in [
            ApprovalDecision::AllowOnce,
            ApprovalDecision::ClearTaintAndAllow,
        ] {
            let mut client = TcpStream::connect(("127.0.0.1", bridge.port)).unwrap();
            client.set_read_timeout(Some(LIMIT)).unwrap();
            ask_for_tunnel(&f, &mut client, upstream.local_addr().unwrap().port());
            bridge.wait_for_directions(2);
            f.answer.send(answer).unwrap();
            assert_eq!(status_of(&mut client), "HTTP/1.1 200");
            client.write_all(b"ping").unwrap();
            let mut sent = [0; 4];
            let (mut link, _) = upstream.accept().unwrap();
            link.read_exact(&mut sent).unwrap();
            assert_eq!(&sent, b"ping");
            drop((client, link));
            bridge.wait_for_directions(0);
        }
        f.replayed();
        handle.shutdown().await;
    }
}
