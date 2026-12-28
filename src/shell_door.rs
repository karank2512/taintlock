//! The three listeners a namespace box has in the supervisor, each on a Unix socket in a directory
//! that the box sees read-only. None of them opens a port on the host.
//!
//! * The agent bridge passes bytes to the ordinary proxy and decides nothing.
//! * The shell door is the only way out of the sandboxed shell. It serves `CONNECT` to the hosts in
//!   `egress.shell_hosts`, asks the taint engine about every tunnel, and never serves a model host,
//!   ends TLS or adds a secret. What an open tunnel carries is not looked at, and a tunnel that is
//!   open stays open when the session is marked.
//! * The SOCKS stub refuses. Without it a client would wait for an answer.
//!
//! The door cannot tell the shell from the agent, which reaches it too. What holds is the reverse:
//! the shell reaches nothing else.

use std::collections::BTreeSet;
use std::future::Future;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;

use crate::audit::{AuditDecision, AuditEvent, AuditLogger, AuditSurface, OwaspTag};
use crate::error::{Result, TaintLockError};
use crate::ipc::Caller;
use crate::proxy::{parse_authority, read_http_request_head, write_error_response};
use crate::taint::{
    ApprovalGate, EnforcedSink, GateClosure, SinkAction, SinkEnforcementOutcome, SinkEvaluation,
    SinkKind, TaintEngine,
};

const MAX_HEAD_BYTES: u64 = 64 * 1024;
const HEAD_LIMIT: Duration = Duration::from_secs(30);
const CONNECT_LIMIT: Duration = Duration::from_secs(10);
const SOCKS_LIMIT: Duration = Duration::from_secs(2);
/// Refusals of the SOCKS stub that are recorded one by one. A client could otherwise fill the log.
const MAX_SOCKS_RECORDS: usize = 256;

/// What the doors did in one session.
#[derive(Debug, Default)]
pub struct DoorCounts {
    /// Tunnels that were opened.
    pub allowed: AtomicUsize,
    /// Requests that the shell door refused.
    pub refused: AtomicUsize,
    /// Connections that the SOCKS stub refused.
    pub socks: AtomicUsize,
}

/// Where a door writes what it did. Without a log nothing is recorded, which only the trial before
/// a session does.
#[derive(Clone)]
pub struct DoorRecords {
    pub audit: Option<Arc<Mutex<AuditLogger>>>,
    pub engine: Option<Arc<TaintEngine>>,
    pub session_id: String,
    pub counts: Arc<DoorCounts>,
}

impl DoorRecords {
    fn append(&self, event_type: &str, decision: AuditDecision, details: Value) -> Result<()> {
        let Some(audit) = &self.audit else {
            return Ok(());
        };
        let written = crate::audit::append_shared(
            audit,
            AuditEvent {
                session_id: self.session_id.clone(),
                surface: AuditSurface::Shell,
                event_type: event_type.to_string(),
                owasp_tag: if decision == AuditDecision::Deny {
                    OwaspTag::Asi01
                } else {
                    OwaspTag::None
                },
                decision,
                details,
                timestamp: None,
            },
        );
        // Later decisions could no longer be explained, on this surface or any other.
        if let (Err(_), Some(engine)) = (&written, &self.engine) {
            engine.close_gates(GateClosure::AuditFailed);
        }
        written
    }
}

/// A listener that is running.
pub struct DoorHandle {
    path: PathBuf,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl DoorHandle {
    /// Stop listening, cut what is still open and remove the socket.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
        let _ = std::fs::remove_file(&self.path);
    }
}

fn serve<F, S>(path: &Path, mut handle: F) -> Result<DoorHandle>
where
    F: FnMut(UnixStream) -> S + Send + 'static,
    S: Future<Output = ()> + Send + 'static,
{
    let listener = UnixListener::bind(path).map_err(|err| TaintLockError::io(path, err))?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        let mut open = JoinSet::new();
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => match accepted {
                    Ok((link, _)) => {
                        open.spawn(handle(link));
                    }
                    // One connection could not be taken, for example without a free descriptor.
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                },
                Some(_) = open.join_next() => {}
            }
        }
        open.shutdown().await;
    });
    Ok(DoorHandle {
        path: path.to_path_buf(),
        shutdown_tx,
        task,
    })
}

// ---------------------------------------------------------------------------------------------
// Agent bridge
// ---------------------------------------------------------------------------------------------

/// Pass every connection on `path` to the proxy on `port` of the host's loopback.
pub fn start_agent_bridge(path: &Path, port: u16) -> Result<DoorHandle> {
    serve(path, move |mut link| async move {
        if let Ok(mut proxy) = TcpStream::connect(("127.0.0.1", port)).await {
            let _ = tokio::io::copy_bidirectional(&mut link, &mut proxy).await;
        }
    })
}

// ---------------------------------------------------------------------------------------------
// Shell door
// ---------------------------------------------------------------------------------------------

/// What the shell door decides with.
pub struct ShellDoor {
    pub engine: Arc<TaintEngine>,
    pub gate: Arc<dyn ApprovalGate>,
    pub records: DoorRecords,
    /// `egress.shell_hosts`.
    pub hosts: BTreeSet<String>,
    /// Port of the agent's proxy on the host's loopback. It injects secrets, so a tunnel to it would
    /// give the shell what only the agent may use.
    pub agent_port: u16,
}

pub fn start_shell_door(path: &Path, door: ShellDoor) -> Result<DoorHandle> {
    let door = Arc::new(door);
    serve(path, move |link| {
        let door = Arc::clone(&door);
        async move {
            // An error means that the client is gone or that nothing could be recorded. Either way
            // the connection ends without a tunnel.
            let _ = door.handle(link).await;
        }
    })
}

const NOT_CONNECT: &str = "only CONNECT is served";
const MODEL_HOST: &str = "a model host is never served to the shell";
const NOT_LISTED: &str = "host is not in egress.shell_hosts";
const AGENT_DOOR: &str = "the agent door is never served to the shell";

/// The host and port of one request, as they appear in every record about it.
struct Target {
    host: String,
    port: u16,
}

impl Target {
    fn details(&self) -> Value {
        json!({
            "door": "shell", "host": self.host, "port": self.port, "method": "CONNECT",
        })
    }

    fn with(&self, fields: Value) -> Value {
        let mut details = self.details();
        if let (Some(all), Value::Object(fields)) = (details.as_object_mut(), fields) {
            all.extend(fields);
        }
        details
    }
}

/// An allowed sink decision, and whether a person gave it.
struct Admitted {
    via_approval: bool,
}

impl ShellDoor {
    async fn refuse<S: AsyncWrite + Unpin>(&self, link: &mut S, reason: &str) -> Result<()> {
        self.records.counts.refused.fetch_add(1, Ordering::SeqCst);
        write_error_response(link, 403, "Forbidden", &format!("taintlock: {reason}")).await
    }

    async fn handle(&self, link: UnixStream) -> Result<()> {
        let mut reader = BufReader::new(link);
        let mut bounded = (&mut reader).take(MAX_HEAD_BYTES);
        let head = timeout(HEAD_LIMIT, read_http_request_head(&mut bounded)).await;
        let Ok(Ok(Some(head))) = head else {
            return Ok(());
        };
        let more = !reader.buffer().is_empty();
        let mut link = reader.into_inner();

        // Nothing leaves while required hooks have not reported, or after the session was
        // invalidated.
        if let Some(closure) = self.engine.gate_closure() {
            self.records.append(
                "egress_denied",
                AuditDecision::Deny,
                json!({"door": "shell", "method": known_method(&head.method), "reason": closure.as_str()}),
            )?;
            return self.refuse(&mut link, closure.as_str()).await;
        }
        if head.method != "CONNECT" {
            self.records.append(
                "shell_egress_denied",
                AuditDecision::Deny,
                json!({"door": "shell", "method": known_method(&head.method), "reason": NOT_CONNECT}),
            )?;
            return self.refuse(&mut link, NOT_CONNECT).await;
        }
        let (host, port) = match parse_authority(&head.target, 443) {
            Some(target) if !more => target,
            _ => {
                let why = "invalid CONNECT authority or data sent ahead of the answer";
                return write_error_response(&mut link, 400, "Bad Request", why).await;
            }
        };
        self.tunnel(link, Target { host, port }).await
    }

    fn unservable(&self, target: &Target) -> Option<&'static str> {
        let local = target.host == "localhost"
            || target.host.ends_with(".localhost")
            || target.host.parse::<IpAddr>().is_ok_and(is_local);
        if self.engine.is_llm_host(&target.host) {
            Some(MODEL_HOST)
        } else if !self.hosts.contains(&target.host) {
            Some(NOT_LISTED)
        } else if local && target.port == self.agent_port {
            Some(AGENT_DOOR)
        } else {
            None
        }
    }

    async fn tunnel(&self, mut link: UnixStream, target: Target) -> Result<()> {
        if let Some(reason) = self.unservable(&target) {
            self.records.append(
                "shell_egress_denied",
                AuditDecision::Deny,
                target.with(json!({"reason": reason})),
            )?;
            return self.refuse(&mut link, reason).await;
        }

        let action = SinkAction {
            surface: AuditSurface::Shell,
            kind: SinkKind::ShellNetworkWrite,
            target: target.host.clone(),
            method: "CONNECT".to_string(),
            path: format!("shell-door://{}:{}", target.host, target.port),
            summary: format!("shell tunnel to {}:{}", target.host, target.port),
            payload_sha256: None,
        };
        let admitted = match self.decide(&target, &action, &link).await? {
            Ok(admitted) => admitted,
            Err(reason) => return self.refuse(&mut link, &reason).await,
        };

        let mut upstream = match self.connect(&target).await {
            Ok(upstream) => upstream,
            Err(Some(reason)) => {
                self.records.append(
                    "shell_egress_denied",
                    AuditDecision::Deny,
                    target.with(json!({"reason": reason})),
                )?;
                return self.refuse(&mut link, reason).await;
            }
            Err(None) => {
                self.records.append(
                    "shell_tunnel_failed",
                    AuditDecision::Info,
                    target.details(),
                )?;
                let why = "taintlock: upstream connect failed";
                return write_error_response(&mut link, 502, "Bad Gateway", why).await;
            }
        };
        // Connecting took time. A session that was marked or closed meanwhile gets no tunnel on the
        // strength of a decision about an earlier state.
        if let Some(reason) = self.outdated(&target, &action, &admitted)? {
            return self.refuse(&mut link, &reason).await;
        }

        // A tunnel carries data in both directions, so its answer counts as read.
        if !self.engine.is_trusted_read_host(&target.host) {
            let source = format!("CONNECT {}:{}", target.host, target.port);
            let seq = self
                .engine
                .mark_untrusted_read(AuditSurface::Shell, source.as_str());
            self.records.append(
                "taint_marked_untrusted",
                AuditDecision::Info,
                json!({"door": "shell", "source": source, "taint_state_seq": seq}),
            )?;
        }
        self.records
            .append("shell_tunnel_open", AuditDecision::Allow, target.details())?;
        self.records.counts.allowed.fetch_add(1, Ordering::SeqCst);
        link.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(TaintLockError::io_no_path)?;
        link.flush().await.map_err(TaintLockError::io_no_path)?;
        let _ = tokio::io::copy_bidirectional(&mut link, &mut upstream).await;
        Ok(())
    }

    /// Ask the policy, and the operator if the policy says so. The inner error is the refusal.
    async fn decide(
        &self,
        target: &Target,
        action: &SinkAction,
        link: &UnixStream,
    ) -> Result<std::result::Result<Admitted, String>> {
        let (engine, gate, asked) = (
            Arc::clone(&self.engine),
            Arc::clone(&self.gate),
            action.clone(),
        );
        let caller = Caller::of(link).map_err(TaintLockError::io_no_path)?;
        let waits = caller.waits_for_tunnel();
        let enforced = tokio::task::spawn_blocking(move || {
            engine.enforce_sink_for(&asked, gate.as_ref(), &waits)
        })
        .await;
        let Ok(EnforcedSink {
            record, outcome, ..
        }) = enforced
        else {
            return Ok(Err("internal approval gate failure".to_string()));
        };
        let held = matches!(outcome, SinkEnforcementOutcome::Held { .. });
        match outcome {
            SinkEnforcementOutcome::Allowed {
                via_approval,
                cleared_taint,
                action_sha256,
            } => {
                if cleared_taint {
                    self.records.append(
                        "taint_cleared_by_human",
                        AuditDecision::Allow,
                        target.with(json!({
                            "action_sha256": action_sha256,
                            "taint_state_seq": record.cleared_state_seq,
                        })),
                    )?;
                }
                let event = if via_approval {
                    "taint_sink_approved_once"
                } else {
                    "taint_sink_allowed"
                };
                let details = target.with(json!({"action_sha256": action_sha256}));
                self.records
                    .append(event, AuditDecision::Allow, record.annotate(details))?;
                Ok(Ok(Admitted { via_approval }))
            }
            // A pending record holds the exact command of a held action. The door knows none.
            SinkEnforcementOutcome::Denied {
                action_sha256,
                reason,
            }
            | SinkEnforcementOutcome::Held {
                action_sha256,
                reason,
            } => {
                let mut details = target.with(json!({
                    "action_sha256": action_sha256, "reason": reason,
                }));
                if held {
                    details["hold"] = json!("not_persisted");
                }
                self.records.append(
                    record.refusal_event(),
                    AuditDecision::Deny,
                    record.annotate(details),
                )?;
                Ok(Err(reason))
            }
        }
    }

    /// Why an admitted tunnel may not be opened any more.
    fn outdated(
        &self,
        target: &Target,
        action: &SinkAction,
        admitted: &Admitted,
    ) -> Result<Option<String>> {
        if admitted.via_approval {
            let Some(closure) = self.engine.gate_closure() else {
                return Ok(None);
            };
            self.records.append(
                "egress_denied",
                AuditDecision::Deny,
                target.with(json!({"reason": closure.as_str()})),
            )?;
            return Ok(Some(closure.as_str().to_string()));
        }
        let (record, evaluation) = self.engine.evaluate_sink_recorded(action);
        let (SinkEvaluation::Deny {
            action_sha256,
            reason,
        }
        | SinkEvaluation::Prompt {
            action_sha256,
            reason,
        }) = evaluation
        else {
            return Ok(None);
        };
        self.records.append(
            "taint_sink_denied",
            AuditDecision::Deny,
            record.annotate(target.with(json!({
                "action_sha256": action_sha256, "reason": reason,
            }))),
        )?;
        Ok(Some(reason))
    }

    /// Connect to one of the target's addresses. `Some` names a refusal, `None` a failure. A listed
    /// name can lead to this host, so the addresses are judged and not only the name.
    async fn connect(
        &self,
        target: &Target,
    ) -> std::result::Result<TcpStream, Option<&'static str>> {
        let attempt = async {
            let found = tokio::net::lookup_host((target.host.as_str(), target.port)).await;
            let addresses: Vec<_> = found.map_err(|_| None)?.collect();
            if target.port == self.agent_port && addresses.iter().any(|a| is_local(a.ip())) {
                return Err(Some(AGENT_DOOR));
            }
            TcpStream::connect(&addresses[..]).await.map_err(|_| None)
        };
        timeout(CONNECT_LIMIT, attempt).await.unwrap_or(Err(None))
    }
}

/// Whether a connection to `ip` ends on this host's loopback.
fn is_local(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    ip.is_loopback() || ip.is_unspecified()
}

/// A method name that is safe to record. The client chose it, so any other text stays out.
fn known_method(method: &str) -> &'static str {
    const KNOWN: [&str; 9] = [
        "CONNECT", "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE",
    ];
    let found = KNOWN.into_iter().find(|name| *name == method);
    found.unwrap_or("other")
}

// ---------------------------------------------------------------------------------------------
// SOCKS stub
// ---------------------------------------------------------------------------------------------

/// Refuse every SOCKS client at once. It never connects anywhere and records nothing of a request.
pub fn start_socks_stub(path: &Path, records: DoorRecords) -> Result<DoorHandle> {
    serve(path, move |mut link| {
        let records = records.clone();
        async move {
            let version = timeout(SOCKS_LIMIT, refuse_socks(&mut link))
                .await
                .unwrap_or(0);
            let earlier = records.counts.socks.fetch_add(1, Ordering::SeqCst);
            let (event, details) = match earlier.cmp(&MAX_SOCKS_RECORDS) {
                std::cmp::Ordering::Less => (
                    "shell_socks_refused",
                    json!({"door": "socks", "version": version}),
                ),
                std::cmp::Ordering::Equal => (
                    "shell_socks_refused_more",
                    json!({"door": "socks", "recorded": MAX_SOCKS_RECORDS}),
                ),
                std::cmp::Ordering::Greater => return,
            };
            let _ = records.append(event, AuditDecision::Deny, details);
            // Closed only now, so that whoever sees the end can also see the record.
            drop(link);
        }
    })
}

/// Answer a greeting with the refusal of its protocol version, and return that version.
async fn refuse_socks(link: &mut UnixStream) -> u8 {
    let version = link.read_u8().await.unwrap_or(0);
    let answer: &[u8] = match version {
        5 => {
            let Ok(count) = link.read_u8().await else {
                return version;
            };
            let mut methods = [0; 255];
            let methods = &mut methods[..usize::from(count)];
            if link.read_exact(methods).await.is_err() {
                return version;
            }
            &[5, 0xff]
        }
        4 => {
            // Command, port and address, then a user id that ends with a zero byte.
            let mut request = [0; 7];
            let _ = link.read_exact(&mut request).await;
            for _ in 0..=255 {
                if !matches!(link.read_u8().await, Ok(1..)) {
                    break;
                }
            }
            &[0, 0x5b, 0, 0, 0, 0, 0, 0]
        }
        _ => return 0,
    };
    let _ = link.write_all(answer).await;
    let _ = link.shutdown().await;
    version
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::verify_audit_log;
    use crate::ca::SessionCa;
    use crate::config::Config;
    use crate::config::{AuthMode, TaintSinkAction};
    use crate::proxy::{ProxyOptions, ProxyServer};
    use crate::taint::{ApprovalDecision, NonInteractiveDenyGate, TaintSnapshot};
    use crate::vault::{HostSecretBackend, SecretVault};
    use serde_json::Value;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicUsize;
    use std::time::Instant;
    use tokio::net::TcpListener;

    const LIMIT: Duration = Duration::from_secs(5);

    /// Answers from a fixed list, and counts the questions.
    struct Scripted(Mutex<Vec<ApprovalDecision>>, AtomicUsize);

    impl ApprovalGate for Scripted {
        fn request_approval(
            &self,
            action: &SinkAction,
            _: &str,
            _: &TaintSnapshot,
        ) -> ApprovalDecision {
            assert_eq!(action.kind, SinkKind::ShellNetworkWrite);
            assert!(action.path.starts_with("shell-door://"));
            self.1.fetch_add(1, Ordering::SeqCst);
            self.0.lock().unwrap().remove(0)
        }
    }

    /// Both doors of a session on Unix sockets, and an upstream that answers with what it got.
    struct Fixture {
        dir: tempfile::TempDir,
        engine: Arc<TaintEngine>,
        audit: Arc<Mutex<AuditLogger>>,
        gate: Arc<Scripted>,
        counts: Arc<DoorCounts>,
        upstream: u16,
        seen: Arc<Mutex<Vec<Vec<u8>>>>,
        door: Option<DoorHandle>,
    }

    fn policy(rule: TaintSinkAction) -> Config {
        let mut cfg = Config::from_yaml_str(&Config::starter_yaml(AuthMode::ApiKey)).unwrap();
        cfg.taint.on_untrusted_read.shell_network_write = rule;
        cfg.egress.shell_hosts = vec!["127.0.0.1".into(), "localhost".into()];
        cfg
    }

    impl Fixture {
        async fn new(rule: TaintSinkAction, answers: Vec<ApprovalDecision>) -> Self {
            Self::with(policy(rule), answers, 1).await
        }

        async fn with(cfg: Config, answers: Vec<ApprovalDecision>, agent_port: u16) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let log = dir.path().join("audit");
            let audit = Arc::new(Mutex::new(AuditLogger::open(&log).unwrap()));
            let engine = Arc::new(TaintEngine::new(&cfg).unwrap());
            let gate = Arc::new(Scripted(Mutex::new(answers), AtomicUsize::new(0)));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let upstream = listener.local_addr().unwrap().port();
            let seen = Arc::new(Mutex::new(Vec::new()));
            let kept = Arc::clone(&seen);
            tokio::spawn(async move {
                while let Ok((mut link, _)) = listener.accept().await {
                    let kept = Arc::clone(&kept);
                    let at = {
                        let mut all = kept.lock().unwrap();
                        all.push(Vec::new());
                        all.len() - 1
                    };
                    tokio::spawn(async move {
                        let mut buf = [0; 4096];
                        while let Ok(n @ 1..) = link.read(&mut buf).await {
                            kept.lock().unwrap()[at].extend_from_slice(&buf[..n]);
                            let _ = link.write_all(b"echo:").await;
                            let _ = link.write_all(&buf[..n]).await;
                        }
                    });
                }
            });
            let counts = Arc::new(DoorCounts::default());
            let door = start_shell_door(
                &dir.path().join("s.sock"),
                ShellDoor {
                    engine: Arc::clone(&engine),
                    gate: gate.clone(),
                    records: DoorRecords {
                        audit: Some(Arc::clone(&audit)),
                        engine: Some(Arc::clone(&engine)),
                        session_id: "sess".into(),
                        counts: Arc::clone(&counts),
                    },
                    hosts: cfg.egress.shell_hosts.iter().cloned().collect(),
                    agent_port,
                },
            )
            .unwrap();
            Self {
                dir,
                engine,
                audit,
                gate,
                counts,
                upstream,
                seen,
                door: Some(door),
            }
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        fn events(&self) -> Vec<Value> {
            let log = self.path("audit");
            if !log.exists() || std::fs::metadata(&log).unwrap().len() == 0 {
                return Vec::new();
            }
            verify_audit_log(&log).unwrap();
            let text = std::fs::read_to_string(log).unwrap();
            text.lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }

        fn kinds(&self) -> Vec<String> {
            let all = self.events().into_iter();
            all.map(|e| e["event_type"].as_str().unwrap().to_string())
                .collect()
        }

        fn read_something(&self) {
            self.engine
                .mark_untrusted_read(AuditSurface::Shell, "claude/Bash");
        }

        /// Send `head` and return the connection and the status of the answer.
        async fn ask(&self, head: &str) -> (UnixStream, u16, String) {
            let mut link = UnixStream::connect(self.path("s.sock")).await.unwrap();
            link.write_all(head.as_bytes()).await.unwrap();
            let mut answer = Vec::new();
            while !answer.ends_with(b"\r\n\r\n") {
                match link.read_u8().await {
                    Ok(byte) => answer.push(byte),
                    Err(_) => break,
                }
            }
            let answer = String::from_utf8(answer).unwrap();
            let status = answer.split(' ').nth(1).and_then(|s| s.parse().ok());
            (link, status.unwrap_or(0), answer)
        }

        async fn connect(&self, host: &str, port: u16) -> (UnixStream, u16) {
            let authority = format!("{host}:{port}");
            let head = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
            let (link, status, _) = self.ask(&head).await;
            (link, status)
        }

        async fn status(&self) -> u16 {
            self.connect("127.0.0.1", self.upstream).await.1
        }

        fn connections(&self) -> usize {
            self.seen.lock().unwrap().len()
        }
    }

    #[tokio::test]
    async fn a_clean_session_tunnels_to_a_listed_host() {
        let f = Fixture::new(TaintSinkAction::Deny, vec![]).await;
        let (mut link, status) = f.connect("127.0.0.1", f.upstream).await;
        assert_eq!(status, 200);
        link.write_all(b"ping").await.unwrap();
        let mut back = [0; 9];
        link.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"echo:ping");
        let log = f.events();
        assert_eq!(
            f.kinds(),
            [
                "taint_sink_allowed",
                "taint_marked_untrusted",
                "shell_tunnel_open"
            ]
        );
        for event in &log {
            assert_eq!(event["surface"], "shell");
            assert_eq!(event["details"]["door"], "shell");
        }
        let allowed = &log[0]["details"];
        assert_eq!(allowed["host"], "127.0.0.1");
        assert_eq!(allowed["port"], f.upstream);
        assert_eq!(allowed["method"], "CONNECT");
        assert_eq!(allowed["policy_rule"], "clean_session_allow");
        assert_eq!(allowed["sink_kind"], "shell_network_write");
        assert_eq!(f.counts.allowed.load(Ordering::SeqCst), 1);
        assert_eq!(f.counts.refused.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn an_unlisted_host_is_refused() {
        let mut cfg = policy(TaintSinkAction::Deny);
        cfg.egress.shell_hosts = vec!["listed.invalid".into()];
        let f = Fixture::with(cfg, vec![], 1).await;
        for host in [
            "127.0.0.1",
            "LISTED.invalid.",
            "sub.listed.invalid",
            "[::1]",
        ] {
            assert_eq!(f.connect(host, f.upstream).await.1, 403, "{host}");
        }
        let log = f.events();
        assert_eq!(log.len(), 4);
        for event in &log {
            assert_eq!(event["event_type"], "shell_egress_denied");
            assert_eq!(event["decision"], "deny");
            let why = "host is not in egress.shell_hosts";
            assert_eq!(event["details"]["reason"], why);
        }
        assert_eq!(f.connections(), 0);
        assert_eq!(f.counts.refused.load(Ordering::SeqCst), 4);
        assert!(!f.engine.is_untrusted());
        // With none listed, which is the default, nothing is reachable at all.
        let mut cfg = policy(TaintSinkAction::Prompt);
        cfg.egress.shell_hosts.clear();
        let f = Fixture::with(cfg, vec![], 1).await;
        assert_eq!(f.status().await, 403);
    }

    #[tokio::test]
    async fn a_model_host_is_refused_even_if_listed_elsewhere() {
        let mut cfg = policy(TaintSinkAction::Deny);
        // Validation refuses such a policy. The door does not rely on that.
        cfg.egress.shell_hosts.push("api.anthropic.com".into());
        let f = Fixture::with(cfg, vec![], 1).await;
        for host in ["api.anthropic.com", "API.Anthropic.com"] {
            assert_eq!(f.connect(host, 443).await.1, 403);
        }
        for event in f.events() {
            assert_eq!(event["event_type"], "shell_egress_denied");
            let why = "a model host is never served to the shell";
            assert_eq!(event["details"]["reason"], why);
        }
    }

    #[tokio::test]
    async fn plain_http_is_refused() {
        let f = Fixture::new(TaintSinkAction::Deny, vec![]).await;
        let url = format!("http://127.0.0.1:{}/private-path?q=secret", f.upstream);
        for method in ["GET", "POST"] {
            let head = format!("{method} {url} HTTP/1.1\r\nCookie: private-header\r\n\r\n");
            assert_eq!(f.ask(&head).await.1, 403);
        }
        for event in f.events() {
            assert_eq!(event["event_type"], "shell_egress_denied");
            assert_eq!(event["details"]["reason"], "only CONNECT is served");
        }
        let raw = std::fs::read_to_string(f.path("audit")).unwrap();
        assert!(!raw.contains("private") && !raw.contains("secret"), "{raw}");
        // Data sent ahead of the answer, and names that are none.
        let early = format!("CONNECT 127.0.0.1:{} HTTP/1.1\r\n\r\nGET", f.upstream);
        assert_eq!(f.ask(&early).await.1, 400);
        for authority in ["127.0.0.1:0", "a/b:443", "u@127.0.0.1:443", ":443"] {
            let head = format!("CONNECT {authority} HTTP/1.1\r\n\r\n");
            assert_eq!(f.ask(&head).await.1, 400, "{authority}");
        }
        assert_eq!(f.events().len(), 2);
        assert_eq!(f.connections(), 0);
    }

    #[tokio::test]
    async fn a_head_without_an_end_is_cut_off() {
        let f = Fixture::new(TaintSinkAction::Deny, vec![]).await;
        let mut link = UnixStream::connect(f.path("s.sock")).await.unwrap();
        let line = vec![b'A'; 128 * 1024];
        let _ = link.write_all(&line).await;
        let mut rest = Vec::new();
        let ended = tokio::time::timeout(LIMIT, link.read_to_end(&mut rest)).await;
        ended.expect("the door closes the connection").ok();
        assert!(rest.is_empty());
        assert!(f.events().is_empty());
    }

    #[tokio::test]
    async fn after_an_untrusted_read_deny_refuses_every_tunnel() {
        let f = Fixture::new(TaintSinkAction::Deny, vec![]).await;
        f.read_something();
        for _ in 0..2 {
            assert_eq!(f.status().await, 403);
        }
        for event in f.events() {
            assert_eq!(event["event_type"], "taint_sink_denied");
            assert_eq!(event["details"]["policy_rule"], "untrusted_sink_deny");
            assert_eq!(event["details"]["pre_human_verdict"], "deny");
        }
        assert_eq!((f.connections(), f.events().len()), (0, 2));
        assert_eq!(f.gate.1.load(Ordering::SeqCst), 0, "nobody was asked");
    }

    #[tokio::test]
    async fn after_an_untrusted_read_prompt_asks_once_per_tunnel() {
        use ApprovalDecision::{AllowOnce, ClearTaintAndAllow, Deny};
        let answers = vec![AllowOnce, Deny, ClearTaintAndAllow];
        let f = Fixture::new(TaintSinkAction::Prompt, answers).await;
        f.read_something();
        assert_eq!(f.status().await, 200);
        assert_eq!(f.kinds()[0], "taint_sink_approved_once");
        assert_eq!(f.status().await, 403);
        assert_eq!(f.kinds().last().unwrap(), "taint_sink_denied");
        assert_eq!(f.connections(), 1);
        let before = f.events().len();
        assert_eq!(f.status().await, 200);
        assert_eq!(
            f.kinds()[before..],
            [
                "taint_cleared_by_human",
                "taint_sink_approved_once",
                "taint_marked_untrusted",
                "shell_tunnel_open"
            ]
        );
        assert!(f.engine.is_untrusted(), "the new tunnel marks it again");
        assert_eq!(f.gate.1.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn a_hold_is_refused_and_says_it_was_not_kept() {
        let f = Fixture::new(TaintSinkAction::Prompt, vec![ApprovalDecision::Hold]).await;
        f.read_something();
        assert_eq!(f.status().await, 403);
        let log = f.events();
        assert_eq!(f.kinds(), ["taint_sink_denied"]);
        assert_eq!(log[0]["details"]["hold"], "not_persisted");
        assert_eq!(log[0]["details"]["pre_human_verdict"], "prompt");
        assert_eq!(f.connections(), 0);
    }

    #[tokio::test]
    async fn closed_gates_refuse_before_anything_else() {
        for closure in [None, Some(GateClosure::UnsandboxedShell)] {
            let f = Fixture::new(TaintSinkAction::Deny, vec![]).await;
            f.engine
                .require_hooks(crate::hook_policy::HookVendor::Claude);
            if let Some(closure) = closure {
                f.engine.close_gates(closure);
            }
            assert_eq!(f.status().await, 403);
            let (_, status, _) = f.ask("GET http://a/ HTTP/1.1\r\n\r\n").await;
            assert_eq!(status, 403);
            assert_eq!(f.kinds(), ["egress_denied", "egress_denied"]);
            let expected = closure.unwrap_or(GateClosure::AwaitingSessionStart);
            assert_eq!(f.events()[0]["details"]["reason"], expected.as_str());
            assert_eq!(f.connections(), 0);
        }
    }

    #[tokio::test]
    async fn an_allowed_tunnel_marks_the_session_unless_the_host_is_trusted() {
        let mut cfg = policy(TaintSinkAction::Deny);
        cfg.taint.trusted_read_hosts = vec!["localhost".into()];
        let f = Fixture::with(cfg, vec![], 1).await;
        assert_eq!(f.connect("localhost", f.upstream).await.1, 200);
        assert!(!f.engine.is_untrusted());
        assert_eq!(f.status().await, 200);
        assert!(f.engine.is_untrusted());
        let marks: Vec<_> = f.events().into_iter().collect();
        let marks: Vec<_> = marks
            .iter()
            .filter(|e| e["event_type"] == "taint_marked_untrusted")
            .collect();
        assert_eq!(marks.len(), 1);
        let source = format!("CONNECT 127.0.0.1:{}", f.upstream);
        assert_eq!(marks[0]["details"]["source"], source.as_str());
        assert_eq!(marks[0]["details"]["taint_state_seq"], 1);
        // Under `deny` that first tunnel is therefore the last one.
        assert_eq!(f.connect("localhost", f.upstream).await.1, 403);
    }

    #[tokio::test]
    async fn no_secret_and_no_handle_is_changed_in_a_tunnel() {
        let f = Fixture::new(TaintSinkAction::Deny, vec![]).await;
        let (mut link, _) = f.connect("127.0.0.1", f.upstream).await;
        let sent = b"x-api-key: tl_sec_0123456789abcdef TL_FAKE_ONLY_BODY";
        link.write_all(sent).await.unwrap();
        let mut back = vec![0; sent.len() + 5];
        link.read_exact(&mut back).await.unwrap();
        assert_eq!(f.seen.lock().unwrap()[0], sent);
        assert_eq!(&back[5..], sent);
        let raw = std::fs::read_to_string(f.path("audit")).unwrap();
        assert!(!raw.contains("tl_sec_") && !raw.contains("TL_FAKE_ONLY"));
    }

    #[tokio::test]
    async fn the_agent_doors_own_port_is_refused() {
        let agent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = agent.local_addr().unwrap().port();
        let f = Fixture::with(policy(TaintSinkAction::Deny), vec![], port).await;
        for host in ["127.0.0.1", "localhost"] {
            assert_eq!(f.connect(host, port).await.1, 403, "{host}");
        }
        for event in f.events() {
            assert_eq!(event["event_type"], "shell_egress_denied");
            let why = "the agent door is never served to the shell";
            assert_eq!(event["details"]["reason"], why);
        }
        let reached = tokio::time::timeout(Duration::from_millis(100), agent.accept()).await;
        assert!(reached.is_err());
        assert_eq!(f.status().await, 200, "other ports of the host are served");
    }

    #[tokio::test]
    async fn an_upstream_that_does_not_answer_is_a_failed_tunnel() {
        let f = Fixture::new(TaintSinkAction::Deny, vec![]).await;
        let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        assert_eq!(f.connect("127.0.0.1", port).await.1, 502);
        assert_eq!(f.kinds(), ["taint_sink_allowed", "shell_tunnel_failed"]);
        assert!(!f.engine.is_untrusted());
    }

    #[tokio::test]
    async fn an_audit_failure_closes_the_gates() {
        let f = Fixture::new(TaintSinkAction::Deny, vec![]).await;
        std::fs::remove_file(f.path("audit")).unwrap();
        assert_ne!(f.status().await, 200);
        assert_eq!(f.engine.gate_closure(), Some(GateClosure::AuditFailed));
        assert_eq!(f.connections(), 0);

        let f = Fixture::new(TaintSinkAction::Deny, vec![]).await;
        let stub = start_socks_stub(&f.path("k.sock"), records(&f)).unwrap();
        std::fs::remove_file(f.path("audit")).unwrap();
        greet(&f.path("k.sock"), &[5, 1, 0]).await;
        assert_eq!(f.engine.gate_closure(), Some(GateClosure::AuditFailed));
        stub.shutdown().await;
    }

    fn records(f: &Fixture) -> DoorRecords {
        DoorRecords {
            audit: Some(Arc::clone(&f.audit)),
            engine: Some(Arc::clone(&f.engine)),
            session_id: "sess".into(),
            counts: Arc::clone(&f.counts),
        }
    }

    /// The whole answer to `greeting`, up to the end of the connection.
    async fn greet(path: &Path, greeting: &[u8]) -> Vec<u8> {
        let mut link = UnixStream::connect(path).await.unwrap();
        link.write_all(greeting).await.unwrap();
        let mut answer = Vec::new();
        let ended = tokio::time::timeout(LIMIT, link.read_to_end(&mut answer)).await;
        // Whatever the stub did not read turns its end into a reset.
        ended.expect("the stub closes the connection").ok();
        answer
    }

    #[tokio::test]
    async fn socks5_and_socks4_are_refused_at_once_and_recorded() {
        let f = Fixture::new(TaintSinkAction::Prompt, vec![]).await;
        let path = f.path("k.sock");
        let stub = start_socks_stub(&path, records(&f)).unwrap();
        let mut socks4 = vec![4, 1, 0, 80, 127, 0, 0, 1];
        socks4.extend_from_slice(b"private-user\0");
        let rejected = [0, 0x5b, 0, 0, 0, 0, 0, 0];
        for (greeting, answer, version) in [
            (&[5, 2, 0, 2][..], &[5, 0xff][..], 5),
            (&socks4, &rejected, 4),
            (b"GET / HTTP/1.1\r\n\r\n", b"", 0),
        ] {
            let started = Instant::now();
            assert_eq!(greet(&path, greeting).await, answer);
            assert!(started.elapsed() < Duration::from_secs(1));
            let event = f.events().pop().unwrap();
            assert_eq!(event["event_type"], "shell_socks_refused");
            assert_eq!(
                (&event["surface"], &event["decision"]),
                (&json!("shell"), &json!("deny"))
            );
            let details = json!({"door": "socks", "version": version});
            assert_eq!(event["details"], details);
        }
        assert_eq!(f.connections(), 0);
        assert!(!f.engine.is_untrusted());

        // A flood is refused to the last connection and does not fill the log.
        for _ in 3..260 {
            assert_eq!(greet(&path, &[5, 1, 0]).await, [5, 0xff]);
        }
        let kinds = f.kinds();
        assert_eq!(kinds.len(), 257);
        assert_eq!(kinds[255], "shell_socks_refused");
        assert_eq!(kinds[256], "shell_socks_refused_more");
        assert_eq!(f.counts.socks.load(Ordering::SeqCst), 260);
        stub.shutdown().await;
        assert!(!path.exists());
    }

    /// Nothing is sent, so the stub gives up by itself.
    #[tokio::test]
    async fn a_silent_socks_client_is_closed() {
        let f = Fixture::new(TaintSinkAction::Prompt, vec![]).await;
        let stub = start_socks_stub(&f.path("k.sock"), records(&f)).unwrap();
        assert!(greet(&f.path("k.sock"), &[]).await.is_empty());
        assert!(greet(&f.path("k.sock"), &[5]).await.is_empty());
        stub.shutdown().await;
    }

    #[tokio::test]
    async fn the_agent_bridge_passes_bytes_to_the_proxy_and_nothing_else() {
        let mut f = Fixture::new(TaintSinkAction::Prompt, vec![]).await;
        let mut cfg = policy(TaintSinkAction::Prompt);
        cfg.secrets.clear();
        let backend = HostSecretBackend::new(f.dir.path());
        let vault = SecretVault::load_from_config(&cfg, &backend).unwrap();
        let proxy = ProxyServer::start(
            Arc::new(cfg),
            Arc::new(vault),
            Arc::new(SessionCa::generate().unwrap()),
            Some(Arc::clone(&f.audit)),
            ProxyOptions {
                session_id: "sess".into(),
                approval_gate: Arc::new(NonInteractiveDenyGate),
                ..ProxyOptions::default()
            },
        )
        .await
        .unwrap();
        let bridge = start_agent_bridge(&f.path("a.sock"), proxy.local_addr().port()).unwrap();
        let stub = start_socks_stub(&f.path("k.sock"), records(&f)).unwrap();
        // The proxy knows no such host. The refusal and its record are the proxy's own.
        let mut link = UnixStream::connect(f.path("a.sock")).await.unwrap();
        link.write_all(b"CONNECT nowhere.invalid:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut answer = String::new();
        link.read_to_string(&mut answer).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 403 "), "{answer}");
        assert!(answer.contains("egress host is not allowlisted"));
        let log = f.events();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0]["surface"], "http");
        assert_eq!(log[0]["event_type"], "egress_denied");

        // An open tunnel ends with its door.
        let (mut tunnel, status) = f.connect("127.0.0.1", f.upstream).await;
        assert_eq!(status, 200);
        for door in [bridge, stub, f.door.take().unwrap()] {
            door.shutdown().await;
        }
        for name in ["a.sock", "s.sock", "k.sock"] {
            assert!(!f.path(name).exists(), "{name}");
        }
        let mut rest = Vec::new();
        let ended = tokio::time::timeout(LIMIT, tunnel.read_to_end(&mut rest)).await;
        ended.expect("the tunnel is cut").ok();
        proxy.shutdown().await;
    }
}
