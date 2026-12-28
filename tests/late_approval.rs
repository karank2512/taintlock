//! A person can answer an approval prompt after the caller that asked has gone. Such an answer runs
//! nothing, so it must neither clear taint nor be recorded as an approval that took effect.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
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
    }
}

fn read_answer(link: UnixStream) -> IpcResponse {
    let mut line = String::new();
    BufReader::new(link).read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap()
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
    drop(f.ask());
    f.answer.send(ApprovalDecision::AllowOnce).unwrap();
    assert_late(&f, &before, &f.settled(skip), "allow_once");
    let report = f.replayed();
    assert_eq!(report["faithfulness"]["coverage"], "1/1 (100.0%)");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clear_taint_after_the_caller_left_clears_nothing() {
    let f = Fixture::new().await;
    let (before, skip) = (state(&f), f.events().len());
    drop(f.ask());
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
    let out = Command::new(env!("CARGO_BIN_EXE_taintlock"))
        .args(["__shim", "git", "--", "push", "origin", "main"])
        .env_clear()
        .env("PATH", &bin)
        .env(IPC_SOCK_ENV, f.ipc.socket_path())
        .env(IPC_TOKEN_ENV, f.ipc.client_token())
        .output()
        .unwrap();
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
    drop(f.ask());
    f.answer.send(ApprovalDecision::Deny).unwrap();
    assert_eq!(kinds(&f.settled(skip)), ["taint_sink_denied"]);
    assert_eq!(state(&f), before);
}

/// A caller that is still there when the person answers, and gone before the answer is written. The
/// test holds the audit lock, so that the supervisor waits between the two.
fn leave_while_the_approval_is_recorded(f: &Fixture, answer: ApprovalDecision) {
    let link = f.ask();
    let revision = f.engine.revision();
    let held = f.audit.lock().unwrap();
    f.answer.send(answer).unwrap();
    if answer == ApprovalDecision::ClearTaintAndAllow {
        wait_for("cleared state", || f.engine.revision() > revision);
    } else {
        sleep(Duration::from_millis(500));
    }
    drop(link);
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
        drop(connect());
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
