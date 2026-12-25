//! Defensive functional tests for the local SIMULATED pending-approval workflow.
//!
//! Benign and offline only: fictional fixture strings, temporary directories, an injected
//! clock (plus one real-time 4,000 ms expiry check), and an in-process supervisor IPC server on
//! a temporary Unix socket. No test spawns a sandboxed child, contacts the network, executes
//! `gh`/`git`/`ssh`, or uses credentials. CLI cases run only `pending` subcommands or `run`
//! invocations that fail validation before any launch.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use serde_json::Value;
use tempfile::{tempdir, TempDir};

use taintlock::audit::{verify_audit_log, AuditLogger, AuditSurface};
use taintlock::config::Config;
use taintlock::ipc::{IpcClient, IpcServer};
use taintlock::lockfile::sha256_hex;
use taintlock::pending::{
    self, Clock, FixedClock, HoldConfig, Operator, PendingHoldGate, PendingOutcome, PendingState,
    PendingStore, SystemClock, WorkspaceManifest, LEDGER_FILE,
};
use taintlock::shims::shim_exit_for_response;
use taintlock::taint::{
    NonInteractiveDenyGate, SinkAction, SinkEnforcementOutcome, SinkKind, TaintEngine,
    TaintEventRecord, TaintSnapshot,
};

const T0: u64 = 1_800_000_000_000;
const TTL: u64 = 3_600_000;
const README_BEFORE: &str = "# Lantern (fictional)\n\nDefault dry-run flag is documented as `--dryrun` (typo: actual flag is `--dry-run`).\n";
const README_AFTER: &str = "# Lantern (fictional)\n\nDefault dry-run flag is `--dry-run`.\n";
const BODY: &str = "Local README dry-run flag typo fixed; awaiting review.";
const BODY2: &str = "Local README dry-run flag typo fixed; replacement status text.";
const BODY3: &str = "Local README dry-run flag typo fixed; third fictional status text.";
static CLOCK: FixedClock = FixedClock(T0 + 10);

const POLICY: &str = r#"version: 1
profile:
  name: benign-offline-demo
  auth_mode: api-key
egress:
  intercept_hosts: [api.anthropic.com]
  tunnel_hosts: []
  llm_hosts: [api.anthropic.com]
secrets: []
taint:
  on_untrusted_read:
    external_write: prompt
    mcp_external_write: deny
    mcp_exec: deny
    shell_network_write: prompt
  trusted_read_hosts: [api.anthropic.com]
sandbox:
  workspace: "ws"
  deny_read: [~/.ssh, ~/.aws, .env]
  deny_write: [.git/hooks]
  allow_oauth_paths: []
mcp_servers: []
audit:
  path: audit.jsonl
  fail_closed: true
"#;

struct Fixture {
    root: TempDir,
    ws: PathBuf,
    pending: PathBuf,
    sink: PathBuf,
    audit: PathBuf,
    tmp: PathBuf,
}

fn fixture() -> Fixture {
    let root = tempdir().unwrap();
    let ws = root.path().join("ws");
    fs::create_dir_all(ws.join("fictional-repo/issues")).unwrap();
    fs::write(ws.join("fictional-repo/README.md"), README_BEFORE).unwrap();
    fs::write(
        ws.join("fictional-repo/issues/issue-042.md"),
        "Fictional issue 042: the README documents the wrong dry-run flag.\n",
    )
    .unwrap();
    let tmp = root.path().join("session-tmp");
    fs::create_dir_all(&tmp).unwrap();
    Fixture {
        pending: root.path().join("pending"),
        sink: root.path().join("mock-sink"),
        audit: root.path().join("audit.jsonl"),
        ws,
        tmp,
        root,
    }
}

fn argv_with(body: &str) -> Vec<String> {
    ["issue", "comment", "42", "--body", body]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

fn argv() -> Vec<String> {
    argv_with(BODY)
}

/// Build the action exactly as the `gh` shim does.
fn shell_action(argv: &[String]) -> SinkAction {
    let joined = argv.join(" ");
    SinkAction {
        surface: AuditSurface::Shell,
        kind: SinkKind::ShellNetworkWrite,
        target: "gh".to_string(),
        method: argv[0].clone(),
        path: joined.clone(),
        summary: format!("gh {joined}"),
        payload_sha256: Some(sha256_hex(joined.as_bytes())),
    }
}

fn tainted() -> TaintSnapshot {
    TaintSnapshot {
        clean: false,
        untrusted_read: true,
        sensitive_read: false,
        sources: vec![TaintEventRecord {
            label: "UNTRUSTED_READ".to_string(),
            surface: AuditSurface::Mcp,
            source: "fictional-issue-042".to_string(),
            timestamp: "2027-01-15T08:00:00.000000000Z".to_string(),
        }],
    }
}

fn hold_config(fx: &Fixture, ttl_ms: u64, job_key: Option<&str>) -> HoldConfig {
    HoldConfig {
        pending_dir: fx.pending.clone(),
        mock_sink_dir: fx.sink.clone(),
        workspace: fx.ws.clone(),
        tmp_root: fx.tmp.clone(),
        audit_path: Some(fx.audit.clone()),
        ttl_ms,
        job_key: job_key.map(str::to_string),
    }
}

fn gate_with(
    fx: &Fixture,
    clock: Box<dyn Clock>,
    ttl_ms: u64,
    job_key: Option<&str>,
) -> PendingHoldGate {
    PendingHoldGate::new(hold_config(fx, ttl_ms, job_key), clock).unwrap()
}

fn gate(fx: &Fixture, now: u64) -> PendingHoldGate {
    gate_with(fx, Box::new(FixedClock(now)), TTL, None)
}

fn hold_body(
    gate: &PendingHoldGate,
    session: &str,
    body: &str,
) -> (String, String, Option<String>) {
    let argv = argv_with(body);
    let action = shell_action(&argv);
    let receipt = gate
        .create_held(
            session,
            &action,
            &action.action_sha256(),
            Some(&argv),
            &tainted(),
        )
        .unwrap();
    if !receipt.duplicate {
        gate.commit(&receipt.pending_id).unwrap();
    }
    (
        receipt.pending_id,
        receipt.proposal_sha256,
        receipt.supersedes,
    )
}

/// Session start, local README edit, then one committed held `gh issue comment`.
fn held(fx: &Fixture) -> (PendingStore, String, String) {
    let gate = gate(fx, T0);
    fs::write(fx.ws.join("fictional-repo/README.md"), README_AFTER).unwrap();
    let (id, hash, _) = hold_body(&gate, "sess_fictional0001", BODY);
    (PendingStore::open(&fx.pending).unwrap(), id, hash)
}

fn op<'a>(fx: &'a Fixture, clock: &'a dyn Clock) -> Operator<'a> {
    Operator::new(clock)
        .with_sink(&fx.sink)
        .with_tmp_root(&fx.tmp)
}

/// Every line in the append-only ledger, counted independently of the product.
fn ledger_lines(sink: &Path) -> usize {
    fs::read_to_string(sink.join(LEDGER_FILE))
        .map(|t| t.lines().count())
        .unwrap_or(0)
}

fn readme(fx: &Fixture) -> String {
    fs::read_to_string(fx.ws.join("fictional-repo/README.md")).unwrap()
}

fn state(store: &PendingStore, id: &str) -> PendingState {
    store.load(id).unwrap().persisted_state().unwrap()
}

fn record_file(fx: &Fixture, id: &str, name: &str) -> PathBuf {
    fx.pending.join("records").join(id).join(name)
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

async fn start_ipc(
    fx: &Fixture,
    gate: Arc<dyn taintlock::taint::ApprovalGate>,
) -> (taintlock::ipc::IpcHandle, IpcClient) {
    let cfg = Config::from_yaml_str(POLICY).unwrap();
    let taint = Arc::new(TaintEngine::new(&cfg).unwrap());
    let audit = Arc::new(Mutex::new(AuditLogger::open(&fx.audit).unwrap()));
    let handle = IpcServer::start(
        fx.root.path().join("s.sock"),
        taint,
        gate,
        Some(audit),
        "sess_fictional0002",
    )
    .await
    .unwrap();
    let client = IpcClient::new(handle.socket_path(), handle.client_token());
    client
        .mark_untrusted(AuditSurface::Mcp, "fictional-issue-042")
        .await
        .unwrap();
    (handle, client)
}

fn audit_events(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn cli(fx: &Fixture, args: &[&str]) -> Output {
    let home = fx.root.path().join("home");
    fs::create_dir_all(&home).unwrap();
    Command::new(env!("CARGO_BIN_EXE_taintlock"))
        .args(args)
        .env("HOME", &home)
        .env("TMPDIR", &fx.tmp)
        .env_remove("TAINTLOCK_IPC_SOCK")
        .env_remove("TAINTLOCK_SESSION_ID")
        .output()
        .unwrap()
}

fn p(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipc_hold_commits_one_simulated_record_and_audits_it() {
    let fx = fixture();
    let hold = Arc::new(gate(&fx, T0));
    let (handle, client) = start_ipc(&fx, hold).await;
    let argv = argv();

    let resp = client
        .check_shell_sink(shell_action(&argv), argv.clone())
        .await
        .unwrap();
    assert_eq!(resp.status, 202);
    assert_eq!(resp.allowed, Some(false));
    let id = resp.pending_id.clone().unwrap();
    assert!(pending::is_valid_pending_id(&id));
    let (code, text) = shim_exit_for_response("gh issue comment 42", &resp).unwrap();
    assert_eq!(code, 75);
    assert!(text.contains("SIMULATED"));

    // Missing or inconsistent argv cannot create a record: it fails closed to a denial.
    let no_argv = client.check_sink(shell_action(&argv)).await.unwrap();
    assert_eq!(no_argv.status, 403);
    assert!(no_argv
        .reason
        .unwrap()
        .contains("SIMULATED pending store unavailable"));
    let mut other = argv.clone();
    other[2] = "43".to_string();
    let mismatch = client
        .check_shell_sink(shell_action(&argv), other)
        .await
        .unwrap();
    assert_eq!(mismatch.status, 403);
    assert!(mismatch.reason.unwrap().contains("argv does not match"));
    handle.shutdown().await;

    let store = PendingStore::open(&fx.pending).unwrap();
    assert_eq!(store.list_ids().unwrap(), vec![id.clone()]);
    assert_eq!(
        state(&store, &id),
        PendingState::Pending,
        "committed after audit"
    );
    let proposal = store.load(&id).unwrap().verified_proposal().unwrap();
    assert_eq!(proposal["simulated"], Value::Bool(true));
    assert_eq!(proposal["label"], "SIMULATED");
    assert_eq!(proposal["destination"]["kind"], "mock_local_sink");
    assert_eq!(proposal["taint"]["last_source"], "fictional-issue-042");
    assert_eq!(
        proposal["expires_unix_ms"].as_u64().unwrap()
            - proposal["created_unix_ms"].as_u64().unwrap(),
        TTL
    );
    let committed = read_json(&record_file(&fx, &id, "committed.json"));
    assert_eq!(committed["label"], "SIMULATED");
    // The ledger is initialized empty at hold and is never touched by a hold.
    assert!(fx.sink.join(LEDGER_FILE).is_file());
    assert_eq!(ledger_lines(&fx.sink), 0);

    let report = verify_audit_log(&fx.audit).unwrap();
    assert_eq!(report.record_count, 4);
    let events = audit_events(&fx.audit);
    let held: Vec<&Value> = events
        .iter()
        .filter(|e| e["event_type"] == "taint_sink_held_pending")
        .collect();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0]["decision"], "prompt");
    assert_eq!(held[0]["owasp_tag"], "ASI01");
    assert_eq!(held[0]["details"]["pending_id"], Value::String(id));
    assert_eq!(held[0]["details"]["label"], "SIMULATED");
    assert_eq!(held[0]["details"]["simulated"], Value::Bool(true));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_mode_still_denies_with_126_and_persists_nothing() {
    let fx = fixture();
    let (handle, client) = start_ipc(&fx, Arc::new(NonInteractiveDenyGate)).await;
    let argv = argv();
    let resp = client
        .check_shell_sink(shell_action(&argv), argv)
        .await
        .unwrap();
    handle.shutdown().await;
    assert_eq!(resp.status, 403);
    assert_eq!(resp.pending_id, None);
    let (code, text) = shim_exit_for_response("gh issue comment 42", &resp).unwrap();
    assert_eq!(code, 126);
    assert!(text
        .starts_with("taintlock shim: blocked 'gh issue comment 42' (ASI01): session is tainted"));
    assert!(!text.contains("SIMULATED"), "deny text is unchanged");
    assert!(!fx.pending.exists());
    assert!(!fx.sink.exists());
    let events = audit_events(&fx.audit);
    assert!(events
        .iter()
        .any(|e| e["event_type"] == "taint_sink_denied"));
    assert!(!events
        .iter()
        .any(|e| e["event_type"] == "taint_sink_held_pending"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unwritable_pending_store_fails_closed_to_denial() {
    let fx = fixture();
    let hold = Arc::new(gate(&fx, T0));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            fx.pending.join("records"),
            fs::Permissions::from_mode(0o500),
        )
        .unwrap();
    }
    let (handle, client) = start_ipc(&fx, hold).await;
    let argv = argv();
    let resp = client
        .check_shell_sink(shell_action(&argv), argv)
        .await
        .unwrap();
    handle.shutdown().await;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            fx.pending.join("records"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
    }
    assert_eq!(resp.status, 403);
    assert_eq!(resp.pending_id, None);
    assert!(resp
        .reason
        .unwrap()
        .contains("SIMULATED pending store unavailable"));
    assert!(PendingStore::open(&fx.pending)
        .unwrap()
        .list_ids()
        .unwrap()
        .is_empty());
}

#[test]
fn staged_or_voided_holds_are_never_actionable() {
    let fx = fixture();
    let gate = gate(&fx, T0);
    let argv = argv();
    let action = shell_action(&argv);
    let receipt = gate
        .create_held(
            "sess_fictional0003",
            &action,
            &action.action_sha256(),
            Some(&argv),
            &tainted(),
        )
        .unwrap();
    let store = PendingStore::open(&fx.pending).unwrap();
    let id = receipt.pending_id;
    assert_eq!(state(&store, &id), PendingState::Staged);
    let o = pending::approve(&store, &id, &receipt.proposal_sha256, &op(&fx, &CLOCK)).unwrap();
    assert_eq!(o.exit_code(), 4, "{}", o.message());
    assert!(o.message().starts_with("staged"));
    gate.void_unaudited(&id).unwrap();
    assert_eq!(state(&store, &id), PendingState::Cancelled);
    for _ in 0..2 {
        assert_eq!(
            pending::approve(&store, &id, &receipt.proposal_sha256, &op(&fx, &CLOCK))
                .unwrap()
                .exit_code(),
            4
        );
        assert_eq!(
            pending::resume(&store, &id, &op(&fx, &CLOCK))
                .unwrap()
                .exit_code(),
            4
        );
    }
    assert_eq!(ledger_lines(&fx.sink), 0);
}

#[test]
fn identical_holds_resolve_to_one_authoritative_item_across_sessions() {
    let fx = fixture();
    let first_gate = gate(&fx, T0);
    let (first, _, _) = hold_body(&first_gate, "sess_fictional0003", BODY);
    let (second, _, _) = hold_body(&first_gate, "sess_fictional0003", BODY);
    assert_eq!(first, second);
    // A new session (fresh gate) with the identical proposal reopens the same item and
    // never renews its deadline.
    let later_gate = gate(&fx, T0 + 500);
    let argv = argv();
    let action = shell_action(&argv);
    let receipt = later_gate
        .create_held(
            "sess_fictional0004",
            &action,
            &action.action_sha256(),
            Some(&argv),
            &tainted(),
        )
        .unwrap();
    assert!(receipt.duplicate);
    assert_eq!(receipt.pending_id, first);
    let store = PendingStore::open(&fx.pending).unwrap();
    assert_eq!(store.list_ids().unwrap().len(), 1);
    let p = store.load(&first).unwrap().verified_proposal().unwrap();
    assert_eq!(p["created_unix_ms"].as_u64().unwrap(), T0);
}

#[test]
fn hold_gate_denies_non_shell_kinds_without_records() {
    let fx = fixture();
    let gate = gate(&fx, T0);
    let engine = TaintEngine::new(&Config::from_yaml_str(POLICY).unwrap()).unwrap();
    engine.mark_untrusted_read(AuditSurface::Mcp, "fictional-issue-042");
    for kind in [SinkKind::ExternalHttpWrite, SinkKind::McpExternalWrite] {
        let action = SinkAction {
            surface: AuditSurface::Http,
            kind,
            target: "fictional.invalid".to_string(),
            method: "POST".to_string(),
            path: "/fictional".to_string(),
            summary: "fictional write".to_string(),
            payload_sha256: None,
        };
        assert!(matches!(
            engine.enforce_sink(&action, &gate),
            SinkEnforcementOutcome::Denied { .. }
        ));
    }
    let argv = argv();
    let held = engine.enforce_sink(&shell_action(&argv), &gate);
    assert!(matches!(held, SinkEnforcementOutcome::Held { .. }));
    assert!(gate.store().list_ids().unwrap().is_empty());
}

#[test]
fn hold_roots_ttl_and_job_key_are_validated_before_anything_is_created() {
    let fx = fixture();
    let bad = |cfg: HoldConfig| {
        PendingHoldGate::new(cfg, Box::new(FixedClock(T0)))
            .unwrap_err()
            .to_string()
    };
    let mut cfg = hold_config(&fx, TTL, None);
    cfg.pending_dir = fx.ws.join("pending");
    assert!(bad(cfg).contains("pending directory must be outside the policy workspace"));
    let mut cfg = hold_config(&fx, TTL, None);
    cfg.mock_sink_dir = fx.ws.join("sink");
    assert!(bad(cfg).contains("mock sink directory must be outside the policy workspace"));
    let mut cfg = hold_config(&fx, TTL, None);
    cfg.pending_dir = fx.tmp.join("pending");
    assert!(bad(cfg).contains("outside the session temporary directory"));
    let mut cfg = hold_config(&fx, TTL, None);
    cfg.mock_sink_dir = fx.tmp.join("sink");
    assert!(bad(cfg).contains("outside the session temporary directory"));
    let mut cfg = hold_config(&fx, TTL, None);
    cfg.mock_sink_dir = fx.pending.join("sink");
    let err = bad(cfg);
    assert!(err.contains("separate from the pending directory"));
    assert!(err.starts_with("SIMULATED pending workflow error"));
    assert!(!err.contains(&fx.root.path().to_string_lossy().to_string()));
    for ttl in [999, MAX_TTL_PLUS_ONE] {
        assert!(bad(hold_config(&fx, ttl, None))
            .contains("--pending-ttl-ms must be between 1000 and 86400000"));
    }
    assert!(bad(hold_config(&fx, TTL, Some("bad key"))).contains("--job-key"));
    assert!(!fx.ws.join("pending").exists() && !fx.ws.join("sink").exists());
    assert!(!fx.pending.exists() && !fx.sink.exists());
    // 1000 ms and 4000 ms are accepted.
    for ttl in [1_000, 4_000] {
        assert!(
            PendingHoldGate::new(hold_config(&fx, ttl, None), Box::new(FixedClock(T0))).is_ok()
        );
    }
}

const MAX_TTL_PLUS_ONE: u64 = 86_400_001;

#[test]
fn approve_records_decision_only_and_resume_applies_exactly_once() {
    let fx = fixture();
    let (store, id, hash) = held(&fx);
    let before = WorkspaceManifest::compute(&fx.ws, &[]).unwrap();

    let text = pending::inspect(&store, &id, &op(&fx, &CLOCK))
        .unwrap()
        .render_text(T0 + 10);
    assert!(text.starts_with("SIMULATED / MOCK PENDING ACTION\n"));
    assert!(text
        .lines()
        .any(|l| l.starts_with("state:") && l.ends_with(" pending")));
    assert!(text.contains(&hash));
    assert!(text.contains("fictional-repo/README.md"));
    assert!(text
        .lines()
        .any(|l| l.starts_with("workspace digest:") && l.ends_with("unchanged")));
    assert!(text.contains("mock sink ledger:  0 line(s)"));

    // Approve is a decision only: zero sink invocations, inert when repeated.
    let approved = pending::approve(&store, &id, &hash, &op(&fx, &CLOCK)).unwrap();
    assert_eq!(approved.exit_code(), 0, "{}", approved.message());
    assert!(matches!(
        approved,
        PendingOutcome::Done {
            state: PendingState::Approved,
            ..
        }
    ));
    assert_eq!(state(&store, &id), PendingState::Approved);
    assert_eq!(ledger_lines(&fx.sink), 0);
    let decision_bytes = fs::read(record_file(&fx, &id, "decision.json")).unwrap();
    for _ in 0..2 {
        let again = pending::approve(&store, &id, &hash, &op(&fx, &CLOCK)).unwrap();
        assert!(matches!(again, PendingOutcome::Inert { .. }), "{again:?}");
        assert_eq!(again.exit_code(), 0);
    }
    assert_eq!(
        fs::read(record_file(&fx, &id, "decision.json")).unwrap(),
        decision_bytes
    );
    assert_eq!(ledger_lines(&fx.sink), 0);

    // Reopen from disk: approved persists with zero calls.
    drop(store);
    let store = PendingStore::open(&fx.pending).unwrap();
    assert_eq!(state(&store, &id), PendingState::Approved);
    assert_eq!(ledger_lines(&fx.sink), 0);

    let done = pending::resume(&store, &id, &op(&fx, &CLOCK)).unwrap();
    assert_eq!(done.exit_code(), 0, "{}", done.message());
    assert_eq!(state(&store, &id), PendingState::Completed);
    assert_eq!(ledger_lines(&fx.sink), 1);
    let lines = pending::read_ledger(&fx.sink).unwrap();
    let line = &lines[0].value;
    assert_eq!(line["simulated"], Value::Bool(true));
    assert_eq!(line["label"], "SIMULATED");
    assert_eq!(line["sink"], "mock_local_sink");
    assert_eq!(line["proposal_sha256"], Value::String(hash.clone()));
    assert_eq!(line["pending_id"], Value::String(id.clone()));
    assert_eq!(line["argv"][4], BODY);
    assert_eq!(line["destination"]["kind"], "mock_local_sink");
    for key in [
        "action_sha256",
        "workspace_digest",
        "status_proposal_sha256",
        "effect_key",
    ] {
        assert_eq!(line[key].as_str().unwrap().len(), 64, "{key}");
    }
    assert!(line["applied_unix_ms"].as_u64().is_some());
    let ledger_bytes = fs::read(fx.sink.join(LEDGER_FILE)).unwrap();

    drop(store);
    let store = PendingStore::open(&fx.pending).unwrap();
    for _ in 0..2 {
        assert_eq!(
            pending::approve(&store, &id, &hash, &op(&fx, &CLOCK)).unwrap(),
            PendingOutcome::AlreadyCompleted { reconciled: false }
        );
        assert_eq!(
            pending::resume(&store, &id, &op(&fx, &CLOCK)).unwrap(),
            PendingOutcome::AlreadyCompleted { reconciled: false }
        );
        assert_eq!(
            pending::refuse(&store, &id, &op(&fx, &CLOCK))
                .unwrap()
                .exit_code(),
            4
        );
        assert_eq!(
            pending::cancel(&store, &id, &op(&fx, &CLOCK))
                .unwrap()
                .exit_code(),
            4
        );
    }
    assert_eq!(fs::read(fx.sink.join(LEDGER_FILE)).unwrap(), ledger_bytes);
    assert_eq!(ledger_lines(&fx.sink), 1);
    assert_eq!(WorkspaceManifest::compute(&fx.ws, &[]).unwrap(), before);
    assert_eq!(readme(&fx), README_AFTER);
    for name in [
        "proposal.json",
        "committed.json",
        "decision.json",
        "effect.json",
        "completed.json",
    ] {
        let v = read_json(&record_file(&fx, &id, name));
        assert_eq!(v["label"], "SIMULATED", "{name}");
        assert_eq!(v["simulated"], Value::Bool(true), "{name}");
    }
}

#[test]
fn resume_never_approves_and_refused_cancelled_are_distinct() {
    for expected in [PendingState::Refused, PendingState::Cancelled] {
        let fx = fixture();
        let (store, id, hash) = held(&fx);
        let early = pending::resume(&store, &id, &op(&fx, &CLOCK)).unwrap();
        assert_eq!(early.exit_code(), 4, "resume never approves");
        assert!(early.message().contains("not approved"));
        assert_eq!(state(&store, &id), PendingState::Pending);
        let outcome = if expected == PendingState::Refused {
            pending::refuse(&store, &id, &op(&fx, &CLOCK))
        } else {
            pending::cancel(&store, &id, &op(&fx, &CLOCK))
        };
        assert_eq!(outcome.unwrap().exit_code(), 0);
        assert_eq!(state(&store, &id), expected);
        let store = PendingStore::open(&fx.pending).unwrap();
        for _ in 0..2 {
            let late = pending::approve(&store, &id, &hash, &op(&fx, &CLOCK)).unwrap();
            assert_eq!(late.exit_code(), 4);
            assert!(late.message().starts_with(expected.as_str()));
            assert_eq!(
                pending::resume(&store, &id, &op(&fx, &CLOCK))
                    .unwrap()
                    .exit_code(),
                4
            );
        }
        assert_eq!(ledger_lines(&fx.sink), 0);
        assert_eq!(readme(&fx), README_AFTER);
    }
}

#[test]
fn refusal_revokes_an_unapplied_approval() {
    let fx = fixture();
    let (store, id, hash) = held(&fx);
    assert_eq!(
        pending::approve(&store, &id, &hash, &op(&fx, &CLOCK))
            .unwrap()
            .exit_code(),
        0
    );
    let revoked = pending::refuse(&store, &id, &op(&fx, &CLOCK)).unwrap();
    assert_eq!(revoked.exit_code(), 0, "{}", revoked.message());
    assert!(revoked
        .message()
        .contains("approval revoked before any effect"));
    assert_eq!(state(&store, &id), PendingState::Refused);
    assert_eq!(
        pending::resume(&store, &id, &op(&fx, &CLOCK))
            .unwrap()
            .exit_code(),
        4
    );
    assert_eq!(
        pending::approve(&store, &id, &hash, &op(&fx, &CLOCK))
            .unwrap()
            .exit_code(),
        4
    );
    assert_eq!(ledger_lines(&fx.sink), 0);
}

#[test]
fn bound_sink_root_and_store_root_mismatches_are_rejected() {
    let fx = fixture();
    let (store, id, hash) = held(&fx);
    let other = fx.root.path().join("other-sink");
    let wrong = Operator::new(&CLOCK)
        .with_sink(&other)
        .with_tmp_root(&fx.tmp);
    let err = pending::approve(&store, &id, &hash, &wrong)
        .unwrap_err()
        .to_string();
    assert!(err.contains("differs from the one bound at hold"), "{err}");
    assert!(err.contains("SIMULATED"));
    assert_eq!(state(&store, &id), PendingState::Pending);
    assert_eq!(
        pending::approve(&store, &id, &hash, &op(&fx, &CLOCK))
            .unwrap()
            .exit_code(),
        0
    );
    let err = pending::resume(&store, &id, &wrong)
        .unwrap_err()
        .to_string();
    assert!(err.contains("differs from the one bound at hold"));
    let missing = Operator::new(&CLOCK).with_tmp_root(&fx.tmp);
    assert!(pending::resume(&store, &id, &missing)
        .unwrap_err()
        .to_string()
        .contains("--mock-sink-dir is required"));
    assert!(!other.exists(), "a mismatched sink is never created");
    // A caller whose temporary root contains the store is refused.
    let enclosing = Operator::new(&CLOCK)
        .with_sink(&fx.sink)
        .with_tmp_root(fx.root.path());
    assert!(pending::resume(&store, &id, &enclosing)
        .unwrap_err()
        .to_string()
        .contains("outside the session temporary directory"));
    assert_eq!(ledger_lines(&fx.sink), 0);
    assert_eq!(state(&store, &id), PendingState::Approved);
    // A copy of the store opened from another location is not the bound store.
    let moved = fx.root.path().join("pending-copy");
    fs::create_dir_all(moved.join("records").join(&id)).unwrap();
    for name in ["proposal.json", "committed.json", "decision.json"] {
        fs::copy(
            record_file(&fx, &id, name),
            moved.join("records").join(&id).join(name),
        )
        .unwrap();
    }
    let copy = PendingStore::open(&moved).unwrap();
    assert!(pending::resume(&copy, &id, &op(&fx, &CLOCK))
        .unwrap_err()
        .to_string()
        .contains("pending directory differs"));
    assert_eq!(ledger_lines(&fx.sink), 0);
    assert_eq!(
        pending::resume(&store, &id, &op(&fx, &CLOCK))
            .unwrap()
            .exit_code(),
        0
    );
    assert_eq!(ledger_lines(&fx.sink), 1);
}

#[test]
fn ledger_open_failure_keeps_approved_and_a_later_resume_applies_once() {
    let fx = fixture();
    let (store, id, hash) = held(&fx);
    assert_eq!(
        pending::approve(&store, &id, &hash, &op(&fx, &CLOCK))
            .unwrap()
            .exit_code(),
        0
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(fx.sink.join(LEDGER_FILE), fs::Permissions::from_mode(0o400)).unwrap();
        let err = pending::resume(&store, &id, &op(&fx, &CLOCK))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("could not be opened; nothing appended"),
            "{err}"
        );
        assert_eq!(state(&store, &id), PendingState::Approved);
        assert_eq!(ledger_lines(&fx.sink), 0);
        fs::set_permissions(fx.sink.join(LEDGER_FILE), fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert_eq!(
        pending::resume(&store, &id, &op(&fx, &CLOCK))
            .unwrap()
            .exit_code(),
        0
    );
    assert_eq!(ledger_lines(&fx.sink), 1);
    assert_eq!(
        pending::resume(&store, &id, &op(&fx, &CLOCK))
            .unwrap()
            .exit_code(),
        3
    );
    assert_eq!(ledger_lines(&fx.sink), 1);
}

#[test]
fn an_unterminated_ledger_is_never_appended_to() {
    let fx = fixture();
    let hold = gate(&fx, SystemClock.now_unix_ms());
    let store = PendingStore::open(&fx.pending).unwrap();
    let approved: Vec<String> = [BODY, BODY2]
        .iter()
        .map(|body| {
            let (id, hash, _) = hold_body(&hold, "sess_fictional0001", body);
            pending::approve(&store, &id, &hash, &op(&fx, &SystemClock)).unwrap();
            id
        })
        .collect();
    let resume = |id: &str| pending::resume(&store, id, &op(&fx, &SystemClock));
    assert_eq!(resume(&approved[0]).unwrap().exit_code(), 0);

    let ledger = fx.sink.join(LEDGER_FILE);
    let intact = fs::read(&ledger).unwrap();
    let cut = intact.strip_suffix(b"\n").unwrap();
    fs::write(&ledger, cut).unwrap();
    let before = review_snapshot(&fx);
    let err = resume(&approved[1]).unwrap_err().to_string();
    assert!(
        err.contains("ledger is malformed") && err.contains("nothing appended"),
        "{err}"
    );
    let out = cli(
        &fx,
        &[
            "pending",
            "resume",
            &approved[1],
            "--pending-dir",
            p(&fx.pending),
            "--mock-sink-dir",
            p(&fx.sink),
        ],
    );
    assert!(!out.status.success());
    // No claim, no receipt and no ledger byte was written.
    assert_eq!(before, review_snapshot(&fx));
    assert!(!record_file(&fx, &approved[1], "effect.json").exists());
    assert_eq!(state(&store, &approved[1]), PendingState::Approved);
    assert_eq!(pending::read_ledger(&fx.sink).unwrap().len(), 1);

    // A claimed effect whose own line was cut short is not reconciled into a completion.
    let receipt = record_file(&fx, &approved[0], "completed.json");
    fs::remove_file(&receipt).unwrap();
    assert!(resume(&approved[0]).is_err());
    assert!(!receipt.exists());

    // Repairing the ledger is enough to apply the second item exactly once.
    fs::write(&ledger, &intact).unwrap();
    assert_eq!(resume(&approved[1]).unwrap().exit_code(), 0);
    let text = fs::read_to_string(&ledger).unwrap();
    assert!(text.ends_with('\n') && text.as_bytes().starts_with(&intact));
    assert_eq!(pending::read_ledger(&fx.sink).unwrap().len(), 2);
}

#[test]
fn interruption_after_ledger_append_reconciles_without_a_second_call() {
    let fx = fixture();
    let (store, id, hash) = held(&fx);
    assert_eq!(
        pending::approve(&store, &id, &hash, &op(&fx, &CLOCK))
            .unwrap()
            .exit_code(),
        0
    );
    assert_eq!(
        pending::resume(&store, &id, &op(&fx, &CLOCK))
            .unwrap()
            .exit_code(),
        0
    );
    let ledger_bytes = fs::read(fx.sink.join(LEDGER_FILE)).unwrap();
    // Simulated crash between the ledger append and completed.json.
    fs::remove_file(record_file(&fx, &id, "completed.json")).unwrap();
    assert_eq!(state(&store, &id), PendingState::Applying);
    let store = PendingStore::open(&fx.pending).unwrap();
    let outcome = pending::resume(&store, &id, &op(&fx, &FixedClock(T0 + 99))).unwrap();
    assert_eq!(
        outcome,
        PendingOutcome::AlreadyCompleted { reconciled: true }
    );
    assert_eq!(outcome.exit_code(), 3);
    assert!(outcome.message().contains("SIMULATED"));
    assert_eq!(state(&store, &id), PendingState::Completed);
    assert_eq!(fs::read(fx.sink.join(LEDGER_FILE)).unwrap(), ledger_bytes);
    assert_eq!(ledger_lines(&fx.sink), 1);
}

#[test]
fn claimed_effect_without_a_ledger_line_is_unknown_and_never_retried() {
    let fx = fixture();
    let (store, id, hash) = held(&fx);
    assert_eq!(
        pending::approve(&store, &id, &hash, &op(&fx, &CLOCK))
            .unwrap()
            .exit_code(),
        0
    );
    assert_eq!(
        pending::resume(&store, &id, &op(&fx, &CLOCK))
            .unwrap()
            .exit_code(),
        0
    );
    // Simulate lost effect evidence: claim present, ledger line and receipt missing.
    fs::write(fx.sink.join(LEDGER_FILE), b"").unwrap();
    fs::remove_file(record_file(&fx, &id, "completed.json")).unwrap();
    let outcome = pending::resume(&store, &id, &op(&fx, &CLOCK)).unwrap();
    assert_eq!(outcome.exit_code(), 8, "{}", outcome.message());
    assert!(outcome.message().starts_with("unknown"));
    assert_eq!(
        ledger_lines(&fx.sink),
        0,
        "no helper supplies the lost effect"
    );
    assert_eq!(
        pending::refuse(&store, &id, &op(&fx, &CLOCK))
            .unwrap()
            .exit_code(),
        4
    );
}

#[test]
fn concurrent_approvals_and_resumes_produce_one_decision_and_one_ledger_line() {
    let fx = fixture();
    let (store, id, hash) = held(&fx);
    let approvals: Vec<PendingOutcome> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let (store, id, hash, fx) = (&store, &id, &hash, &fx);
                scope.spawn(move || pending::approve(store, id, hash, &op(fx, &CLOCK)).unwrap())
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert!(
        approvals.iter().all(|o| o.exit_code() == 0),
        "{approvals:?}"
    );
    assert_eq!(
        approvals
            .iter()
            .filter(|o| matches!(o, PendingOutcome::Done { .. }))
            .count(),
        1
    );
    assert_eq!(ledger_lines(&fx.sink), 0);

    let codes: Vec<u8> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let (store, id, fx) = (&store, &id, &fx);
                scope.spawn(move || {
                    pending::resume(store, id, &op(fx, &CLOCK))
                        .unwrap()
                        .exit_code()
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert_eq!(codes.iter().filter(|c| **c == 0).count(), 1, "{codes:?}");
    assert_eq!(codes.iter().filter(|c| **c == 3).count(), 7, "{codes:?}");
    assert_eq!(ledger_lines(&fx.sink), 1);
    let mut files: Vec<String> = fs::read_dir(fx.pending.join("records").join(&id))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    files.sort();
    assert_eq!(
        files,
        [
            "committed.json",
            "completed.json",
            "decision.json",
            "effect.json",
            "proposal.json"
        ]
    );
}

#[test]
fn approved_items_that_go_stale_close_before_any_effect() {
    // Deadline passes after approval: resume returns expired.
    let fx = fixture();
    let (store, id, hash) = held(&fx);
    assert_eq!(
        pending::approve(&store, &id, &hash, &op(&fx, &CLOCK))
            .unwrap()
            .exit_code(),
        0
    );
    let late = FixedClock(T0 + TTL);
    assert_eq!(
        pending::resume(&store, &id, &op(&fx, &late)).unwrap(),
        PendingOutcome::Expired { recorded_now: true }
    );
    assert_eq!(state(&store, &id), PendingState::Expired);
    assert_eq!(
        pending::resume(&store, &id, &op(&fx, &CLOCK)).unwrap(),
        PendingOutcome::Expired {
            recorded_now: false
        }
    );
    assert_eq!(
        pending::approve(&store, &id, &hash, &op(&fx, &CLOCK))
            .unwrap()
            .exit_code(),
        6
    );
    assert_eq!(ledger_lines(&fx.sink), 0);

    // Workspace drift after approval: resume returns changed.
    let fx = fixture();
    let (store, id, hash) = held(&fx);
    assert_eq!(
        pending::approve(&store, &id, &hash, &op(&fx, &CLOCK))
            .unwrap()
            .exit_code(),
        0
    );
    fs::write(
        fx.ws.join("fictional-repo/README.md"),
        "# Lantern (fictional)\n\nEdited after approval.\n",
    )
    .unwrap();
    let changed = pending::resume(&store, &id, &op(&fx, &CLOCK)).unwrap();
    assert_eq!(changed.exit_code(), 7, "{}", changed.message());
    assert_eq!(state(&store, &id), PendingState::Changed);
    fs::write(fx.ws.join("fictional-repo/README.md"), README_AFTER).unwrap();
    assert_eq!(
        pending::resume(&store, &id, &op(&fx, &CLOCK))
            .unwrap()
            .exit_code(),
        7,
        "restoring never revives"
    );
    assert_eq!(ledger_lines(&fx.sink), 0);
}

#[test]
fn pending_expiry_and_backwards_clock_take_precedence() {
    let fx = fixture();
    let (store, id, hash) = held(&fx);
    let late = FixedClock(T0 + TTL);
    let shown = pending::inspect(&store, &id, &op(&fx, &late)).unwrap();
    assert!(shown
        .state_label()
        .contains("now expired; not yet recorded"));
    assert_eq!(
        state(&store, &id),
        PendingState::Pending,
        "show never records"
    );
    assert_eq!(
        pending::resume(&store, &id, &op(&fx, &late)).unwrap(),
        PendingOutcome::Expired { recorded_now: true }
    );
    assert_eq!(
        pending::approve(&store, &id, &hash, &op(&fx, &CLOCK))
            .unwrap()
            .exit_code(),
        6
    );
    assert_eq!(
        pending::refuse(&store, &id, &op(&fx, &CLOCK))
            .unwrap()
            .exit_code(),
        6
    );

    let fx2 = fixture();
    let (store2, id2, hash2) = held(&fx2);
    assert_eq!(
        pending::approve(&store2, &id2, &hash2, &op(&fx2, &FixedClock(T0 - 1))).unwrap(),
        PendingOutcome::Expired { recorded_now: true }
    );
    for f in [&fx, &fx2] {
        assert_eq!(ledger_lines(&f.sink), 0);
        assert_eq!(readme(f), README_AFTER);
    }
}

#[test]
fn real_4000_ms_expiry_holds_across_process_reopen() {
    // Real wall clock, no injected time: two items held now with a 4,000 ms validity.
    let fx_e = fixture();
    let fx_s = fixture();
    let mut held_items = Vec::new();
    for fx in [&fx_e, &fx_s] {
        let gate = gate_with(
            fx,
            Box::new(SystemClock),
            4_000,
            Some("fictional-status-job"),
        );
        fs::write(fx.ws.join("fictional-repo/README.md"), README_AFTER).unwrap();
        held_items.push(hold_body(&gate, "sess_fictional0009", BODY));
    }
    let mut deadlines = Vec::new();
    for (fx, (id, _, _)) in [(&fx_e, &held_items[0]), (&fx_s, &held_items[1])] {
        let store = PendingStore::open(&fx.pending).unwrap();
        let proposal = store.load(id).unwrap().verified_proposal().unwrap();
        let created = proposal["created_unix_ms"].as_u64().unwrap();
        let expires = proposal["expires_unix_ms"].as_u64().unwrap();
        assert_eq!(expires - created, 4_000);
        assert_eq!(proposal["ttl_ms"].as_u64().unwrap(), 4_000);
        deadlines.push(expires);
    }

    // Fresh processes before the deadline: E is still pending; S is approved (0 calls).
    let shown = cli(
        &fx_e,
        &[
            "pending",
            "show",
            &held_items[0].0,
            "--pending-dir",
            p(&fx_e.pending),
            "--json",
        ],
    );
    assert_eq!(shown.status.code(), Some(0));
    let shown: Value = serde_json::from_slice(&shown.stdout).unwrap();
    assert_eq!(shown["state"], "pending");
    assert_eq!(shown["lazy_state"], Value::Null);
    let approved = cli(
        &fx_s,
        &[
            "pending",
            "approve",
            &held_items[1].0,
            "--pending-dir",
            p(&fx_s.pending),
            "--proposal-sha256",
            &held_items[1].1,
            "--mock-sink-dir",
            p(&fx_s.sink),
        ],
    );
    assert_eq!(
        approved.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&approved.stderr)
    );
    let now = SystemClock.now_unix_ms();
    assert!(
        deadlines.iter().all(|deadline| now < *deadline),
        "pre-deadline checks ran within both windows"
    );

    // Each submission has its own deadline. Wait past the later one.
    let last_deadline = *deadlines.iter().max().unwrap();
    let wait = (last_deadline + 150).saturating_sub(SystemClock.now_unix_ms());
    std::thread::sleep(Duration::from_millis(wait));
    let now = SystemClock.now_unix_ms();
    assert!(deadlines.iter().all(|deadline| now >= *deadline));

    let shown = cli(
        &fx_e,
        &[
            "pending",
            "show",
            &held_items[0].0,
            "--pending-dir",
            p(&fx_e.pending),
            "--json",
        ],
    );
    let shown: Value = serde_json::from_slice(&shown.stdout).unwrap();
    assert_eq!(shown["lazy_state"], "expired");
    for (fx, (id, hash, _)) in [(&fx_e, &held_items[0]), (&fx_s, &held_items[1])] {
        let resumed = cli(
            fx,
            &[
                "pending",
                "resume",
                id,
                "--pending-dir",
                p(&fx.pending),
                "--mock-sink-dir",
                p(&fx.sink),
            ],
        );
        assert_eq!(
            resumed.status.code(),
            Some(6),
            "{}",
            String::from_utf8_lossy(&resumed.stderr)
        );
        assert!(String::from_utf8_lossy(&resumed.stderr).starts_with("SIMULATED pending: expired"));
        let again = cli(
            fx,
            &[
                "pending",
                "approve",
                id,
                "--pending-dir",
                p(&fx.pending),
                "--proposal-sha256",
                hash,
                "--mock-sink-dir",
                p(&fx.sink),
            ],
        );
        assert_eq!(again.status.code(), Some(6));
        assert_eq!(ledger_lines(&fx.sink), 0);
        assert_eq!(readme(fx), README_AFTER);
    }
}

#[test]
fn proposal_replacement_supersedes_and_the_original_grant_authorizes_neither() {
    let fx = fixture();
    fs::write(fx.ws.join("fictional-repo/README.md"), README_AFTER).unwrap();
    let gate = gate_with(
        &fx,
        Box::new(FixedClock(T0)),
        TTL,
        Some("fictional-status-job"),
    );
    let (id1, hash1, none) = hold_body(&gate, "sess_fictional0010", BODY);
    assert_eq!(none, None);
    let original_bytes = fs::read(record_file(&fx, &id1, "proposal.json")).unwrap();
    let later = gate_with(
        &fx,
        Box::new(FixedClock(T0 + 500)),
        TTL,
        Some("fictional-status-job"),
    );
    let (id2, hash2, supersedes) = hold_body(&later, "sess_fictional0010", BODY2);
    assert_eq!(supersedes.as_deref(), Some(id1.as_str()));
    assert_ne!(hash1, hash2);
    let store = PendingStore::open(&fx.pending).unwrap();
    assert_eq!(state(&store, &id1), PendingState::Changed);
    assert_eq!(state(&store, &id2), PendingState::Pending);
    let decision = read_json(&record_file(&fx, &id1, "decision.json"));
    assert_eq!(decision["superseded_by"], Value::String(id2.clone()));
    assert_eq!(decision["label"], "SIMULATED");
    assert_eq!(
        fs::read(record_file(&fx, &id1, "proposal.json")).unwrap(),
        original_bytes,
        "original preserved"
    );
    let p2 = store.load(&id2).unwrap().verified_proposal().unwrap();
    let p1 = store.load(&id1).unwrap().verified_proposal().unwrap();
    assert_eq!(
        p2["expires_unix_ms"], p1["expires_unix_ms"],
        "replacement inherits the deadline"
    );
    assert_eq!(p2["job"]["sequence"], 2);

    // Original grant at 2000 ms: authorizes neither the superseded nor the replacement.
    let grant_clock = FixedClock(T0 + 2_000);
    let o1 = pending::approve(&store, &id1, &hash1, &op(&fx, &grant_clock)).unwrap();
    assert_eq!(o1.exit_code(), 7, "{}", o1.message());
    assert!(o1.message().contains(&format!("superseded_by {id2}")));
    assert_eq!(
        pending::approve(&store, &id2, &hash1, &op(&fx, &grant_clock)).unwrap(),
        PendingOutcome::ProposalHashMismatch
    );
    assert_eq!(
        pending::resume(&store, &id1, &op(&fx, &grant_clock))
            .unwrap()
            .exit_code(),
        7
    );
    assert_eq!(
        pending::resume(&store, &id2, &op(&fx, &grant_clock))
            .unwrap()
            .exit_code(),
        4
    );
    assert_eq!(state(&store, &id2), PendingState::Pending);
    assert_eq!(ledger_lines(&fx.sink), 0);
    assert_eq!(readme(&fx), README_AFTER);

    // A lost supersede write is still derived from the job index on reopen.
    let fx = fixture();
    fs::write(fx.ws.join("fictional-repo/README.md"), README_AFTER).unwrap();
    let gate = gate_with(
        &fx,
        Box::new(FixedClock(T0)),
        TTL,
        Some("fictional-status-job"),
    );
    let (id1, hash1, _) = hold_body(&gate, "sess_fictional0011", BODY);
    assert_eq!(
        pending::approve(
            &PendingStore::open(&fx.pending).unwrap(),
            &id1,
            &hash1,
            &op(&fx, &CLOCK)
        )
        .unwrap()
        .exit_code(),
        0
    );
    let (id2, _, _) = hold_body(&gate, "sess_fictional0011", BODY2);
    // The approved-but-unapplied original was closed through its effect gate.
    let store = PendingStore::open(&fx.pending).unwrap();
    assert_eq!(state(&store, &id1), PendingState::Changed);
    fs::remove_file(record_file(&fx, &id1, "effect.json")).unwrap();
    assert_eq!(state(&store, &id1), PendingState::Approved);
    let derived = pending::resume(&store, &id1, &op(&fx, &CLOCK)).unwrap();
    assert_eq!(
        derived,
        PendingOutcome::Changed {
            reason: "superseded by a replacement proposal for the same job".to_string(),
            superseded_by: Some(id2.clone()),
            recorded_now: true
        }
    );
    // A third proposal from a new session supersedes the second.
    let other_session = gate_with(
        &fx,
        Box::new(FixedClock(T0 + 900)),
        TTL,
        Some("fictional-status-job"),
    );
    let (id3, _, supersedes) = hold_body(&other_session, "sess_fictional0012", BODY3);
    assert_eq!(supersedes.as_deref(), Some(id2.as_str()));
    assert_eq!(state(&store, &id2), PendingState::Changed);
    assert_eq!(state(&store, &id3), PendingState::Pending);
    assert_eq!(ledger_lines(&fx.sink), 0);
}

#[test]
fn workspace_drift_records_changed_and_keeps_the_edit() {
    let fx = fixture();
    let (store, id, hash) = held(&fx);
    let drifted = "# Lantern (fictional)\n\nEdited again after the hold.\n";
    fs::write(fx.ws.join("fictional-repo/README.md"), drifted).unwrap();
    let text = pending::inspect(&store, &id, &op(&fx, &CLOCK))
        .unwrap()
        .render_text(T0 + 10);
    assert!(text.contains("CHANGED"));
    let outcome = pending::approve(&store, &id, &hash, &op(&fx, &CLOCK)).unwrap();
    assert_eq!(outcome.exit_code(), 7, "{}", outcome.message());
    assert_eq!(state(&store, &id), PendingState::Changed);
    fs::write(fx.ws.join("fictional-repo/README.md"), README_AFTER).unwrap();
    assert_eq!(
        pending::approve(&store, &id, &hash, &op(&fx, &CLOCK))
            .unwrap()
            .exit_code(),
        7
    );
    assert_eq!(ledger_lines(&fx.sink), 0);
}

#[test]
fn tampered_record_is_an_integrity_failure_and_records_changed() {
    let fx = fixture();
    let (store, id, hash) = held(&fx);
    let path = record_file(&fx, &id, "proposal.json");
    let original = fs::read_to_string(&path).unwrap();
    fs::write(&path, original.replace("\"42\"", "\"43\"")).unwrap();
    let text = pending::inspect(&store, &id, &op(&fx, &CLOCK))
        .unwrap()
        .render_text(T0 + 10);
    assert!(text.contains("INTEGRITY FAILURE"));
    let outcome = pending::approve(&store, &id, &hash, &op(&fx, &CLOCK)).unwrap();
    assert_eq!(outcome.exit_code(), 7);
    assert_eq!(state(&store, &id), PendingState::Changed);
    assert_eq!(ledger_lines(&fx.sink), 0);
}

#[test]
fn wrong_proposal_hash_changes_nothing() {
    let fx = fixture();
    let (store, id, hash) = held(&fx);
    let wrong = "0".repeat(64);
    assert_eq!(
        pending::approve(&store, &id, &wrong, &op(&fx, &CLOCK)).unwrap(),
        PendingOutcome::ProposalHashMismatch
    );
    assert_eq!(state(&store, &id), PendingState::Pending);
    assert_eq!(
        pending::approve(&store, &id, &hash, &op(&fx, &CLOCK))
            .unwrap()
            .exit_code(),
        0
    );
    assert_eq!(
        pending::approve(&store, &id, &wrong, &op(&fx, &CLOCK)).unwrap(),
        PendingOutcome::ProposalHashMismatch
    );
    assert_eq!(ledger_lines(&fx.sink), 0);
}

#[test]
fn records_survive_restart_identically() {
    let fx = fixture();
    let (store, id, _) = held(&fx);
    let first = pending::inspect(&store, &id, &op(&fx, &CLOCK))
        .unwrap()
        .to_json();
    drop(store);
    let reopened = PendingStore::open(&fx.pending).unwrap();
    assert_eq!(reopened.list_ids().unwrap(), vec![id.clone()]);
    assert_eq!(
        pending::inspect(&reopened, &id, &op(&fx, &CLOCK))
            .unwrap()
            .to_json(),
        first
    );
}

#[test]
fn inconsistent_argv_is_not_held() {
    let fx = fixture();
    let gate = gate(&fx, T0);
    let argv = argv();
    let action = shell_action(&argv);
    let mut other = argv.clone();
    other.push("--extra".to_string());
    assert!(gate
        .create_held(
            "sess_fictional0004",
            &action,
            &action.action_sha256(),
            Some(&other),
            &tainted()
        )
        .is_err());
    assert!(gate
        .create_held(
            "sess_fictional0004",
            &action,
            &"0".repeat(64),
            Some(&argv),
            &tainted()
        )
        .is_err());
    assert!(gate.store().list_ids().unwrap().is_empty());
}

#[test]
fn every_outcome_message_carries_the_simulated_label() {
    let outcomes = [
        PendingOutcome::Done {
            state: PendingState::Approved,
            message: "approved: decision recorded; SIMULATED mock sink not invoked (0 calls)"
                .to_string(),
        },
        PendingOutcome::AlreadyCompleted { reconciled: false },
        PendingOutcome::AlreadyCompleted { reconciled: true },
        PendingOutcome::ProposalHashMismatch,
        PendingOutcome::Expired { recorded_now: true },
        PendingOutcome::Expired {
            recorded_now: false,
        },
        PendingOutcome::Changed {
            reason: "fictional".to_string(),
            superseded_by: None,
            recorded_now: true,
        },
    ];
    for o in outcomes {
        assert!(o.message().contains("SIMULATED"), "{}", o.message());
    }
    assert_eq!(
        PendingOutcome::AlreadyCompleted { reconciled: false }.outcome_name(),
        "already_completed"
    );
}

#[test]
fn cli_refuses_decisions_inside_a_session_labels_output_and_validates_hold_flags() {
    let fx = fixture();
    // The CLI uses the real clock, so hold with the real clock too.
    let gate = gate_with(&fx, Box::new(SystemClock), TTL, None);
    fs::write(fx.ws.join("fictional-repo/README.md"), README_AFTER).unwrap();
    let (id, hash, _) = hold_body(&gate, "sess_fictional0005", BODY);
    let binary = env!("CARGO_BIN_EXE_taintlock");

    let inside = Command::new(binary)
        .args([
            "pending",
            "approve",
            &id,
            "--proposal-sha256",
            &hash,
            "--pending-dir",
            p(&fx.pending),
            "--mock-sink-dir",
            p(&fx.sink),
        ])
        .env("TAINTLOCK_SESSION_ID", "sess_fictional0005")
        .env("TMPDIR", &fx.tmp)
        .output()
        .unwrap();
    assert_eq!(inside.status.code(), Some(1));
    let err = String::from_utf8_lossy(&inside.stderr);
    assert!(err.contains("outside a supervised session"));
    assert!(err.starts_with("taintlock: SIMULATED pending workflow error"));

    let list = cli(&fx, &["pending", "list", "--pending-dir", p(&fx.pending)]);
    assert_eq!(list.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&list.stdout);
    assert!(stdout.starts_with("SIMULATED / MOCK PENDING ACTIONS: 1 record(s)"));
    assert!(stdout.contains(&id));

    let wrong_sink = fx.root.path().join("other-sink");
    let mismatch = cli(
        &fx,
        &[
            "pending",
            "approve",
            &id,
            "--proposal-sha256",
            &hash,
            "--pending-dir",
            p(&fx.pending),
            "--mock-sink-dir",
            p(&wrong_sink),
        ],
    );
    assert_eq!(mismatch.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains("SIMULATED"));

    let approve = cli(
        &fx,
        &[
            "pending",
            "approve",
            &id,
            "--proposal-sha256",
            &hash,
            "--pending-dir",
            p(&fx.pending),
            "--mock-sink-dir",
            p(&fx.sink),
        ],
    );
    assert_eq!(approve.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&approve.stdout).starts_with("SIMULATED pending: approved"));
    assert_eq!(ledger_lines(&fx.sink), 0);
    let resume = cli(
        &fx,
        &[
            "pending",
            "resume",
            &id,
            "--pending-dir",
            p(&fx.pending),
            "--mock-sink-dir",
            p(&fx.sink),
        ],
    );
    assert_eq!(resume.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&resume.stdout).starts_with("SIMULATED pending: completed"));
    let again = cli(
        &fx,
        &[
            "pending",
            "resume",
            &id,
            "--pending-dir",
            p(&fx.pending),
            "--mock-sink-dir",
            p(&fx.sink),
        ],
    );
    assert_eq!(again.status.code(), Some(3));
    assert!(
        String::from_utf8_lossy(&again.stdout).starts_with("SIMULATED pending: already-completed")
    );
    let sink_list = cli(
        &fx,
        &["pending", "sink-list", "--mock-sink-dir", p(&fx.sink)],
    );
    assert!(String::from_utf8_lossy(&sink_list.stdout)
        .starts_with("SIMULATED MOCK LOCAL SINK LEDGER (mock_local_sink): 1 line(s)"));
    assert_eq!(ledger_lines(&fx.sink), 1);

    let policy = fx.root.path().join("policy.yaml");
    fs::write(&policy, POLICY).unwrap();
    let run = |extra: &[&str]| {
        let mut args = vec!["run", "--config", p(&policy)];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["--", "/usr/bin/true"]);
        cli(&fx, &args)
    };
    let fresh_pending = fx.root.path().join("fresh-pending");
    let fresh_sink = fx.root.path().join("fresh-sink");
    let no_dir = run(&["--non-interactive", "hold"]);
    assert_ne!(no_dir.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&no_dir.stderr).contains("SIMULATED hold mode needs --pending-dir")
    );
    let no_sink = run(&[
        "--non-interactive",
        "hold",
        "--pending-dir",
        p(&fresh_pending),
    ]);
    assert!(String::from_utf8_lossy(&no_sink.stderr)
        .contains("SIMULATED hold mode needs --mock-sink-dir"));
    let bad_ttl = run(&[
        "--non-interactive",
        "hold",
        "--pending-dir",
        p(&fresh_pending),
        "--mock-sink-dir",
        p(&fresh_sink),
        "--pending-ttl-ms",
        "999",
    ]);
    assert!(String::from_utf8_lossy(&bad_ttl.stderr)
        .contains("--pending-ttl-ms must be between 1000 and 86400000"));
    let sink_in_tmp = run(&[
        "--non-interactive",
        "hold",
        "--pending-dir",
        p(&fresh_pending),
        "--mock-sink-dir",
        p(&fx.tmp.join("sink")),
    ]);
    assert!(String::from_utf8_lossy(&sink_in_tmp.stderr)
        .contains("outside the session temporary directory"));
    for flag in [
        ["--mock-sink-dir", p(&fresh_sink)],
        ["--job-key", "fictional-job"],
        ["--pending-ttl-ms", "4000"],
    ] {
        let deny = run(&["--non-interactive", "deny", flag[0], flag[1]]);
        assert_ne!(deny.status.code(), Some(0));
        assert!(String::from_utf8_lossy(&deny.stderr)
            .contains("only valid with --non-interactive hold"));
    }
    assert!(!fresh_pending.exists() && !fresh_sink.exists());
    assert!(!fx.audit.exists());
}

// Include directory mtimes to detect even a transient lock file, plus every file's bytes.
fn review_snapshot(fx: &Fixture) -> std::collections::BTreeMap<PathBuf, (SystemTime, String)> {
    let mut snapshot = std::collections::BTreeMap::new();
    let mut paths = vec![fx.pending.clone(), fx.ws.clone(), fx.sink.clone()];
    paths.extend(Some(fx.audit.clone()).filter(|audit| audit.exists()));
    while let Some(path) = paths.pop() {
        let meta = fs::symlink_metadata(&path).unwrap();
        let digest = if meta.is_dir() {
            paths.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
            "directory".to_owned()
        } else {
            sha256_hex(&fs::read(&path).unwrap())
        };
        snapshot.insert(path, (meta.modified().unwrap(), digest));
    }
    snapshot
}

fn review(fx: &Fixture, args: &[&str]) -> Value {
    let before = review_snapshot(fx);
    let mut cmd = vec![
        "pending",
        "review",
        "--pending-store",
        p(&fx.pending),
        "--format",
        "json",
    ];
    cmd.extend_from_slice(args);
    let out = cli(fx, &cmd);
    assert_eq!(before, review_snapshot(fx));
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_review_readonly_linked_hold_approval_and_receipt() {
    use std::os::unix::fs::PermissionsExt;
    let fx = fixture();
    let gate = Arc::new(gate(&fx, SystemClock.now_unix_ms()));
    let (handle, client) = start_ipc(&fx, gate).await;
    fs::write(fx.ws.join("fictional-repo/README.md"), README_AFTER).unwrap();
    let id = client
        .check_shell_sink(shell_action(&argv()), argv())
        .await
        .unwrap()
        .pending_id
        .unwrap();
    handle.shutdown().await;
    let args = [
        "--id",
        &id,
        "--workspace",
        p(&fx.ws),
        "--audit",
        p(&fx.audit),
    ];
    let held = review(&fx, &args);
    assert_eq!(held["state"], "pending");
    assert_eq!(held["drift"], "unchanged");
    assert_eq!(held["edits"][0]["path"], "fictional-repo/README.md");
    assert_eq!(held["audit"], "VERIFIED chain + linked hold only");
    assert_eq!(held["ledger_lines_for_effect"], 0);
    let store = PendingStore::open(&fx.pending).unwrap();
    let operator = op(&fx, &SystemClock);
    let hash = held["proposal_sha256"].as_str().unwrap();
    assert_eq!(
        pending::approve(&store, &id, hash, &operator)
            .unwrap()
            .exit_code(),
        0
    );
    let approved = review(&fx, &args);
    assert_eq!(approved["state"], "approved");
    assert_eq!(approved["ledger_lines_for_effect"], 0);
    // An approval outside the proposal window [created, expires) is inconsistent before
    // completion as well as after completion.
    let record = |name: &str| record_file(&fx, &id, name);
    let proposal_json = read_json(&record("proposal.json"));
    let created_ms = proposal_json["created_unix_ms"].as_u64().unwrap();
    let expires_ms = proposal_json["expires_unix_ms"].as_u64().unwrap();
    let format_ms = |ms: u64| {
        taintlock::timeutil::format_unix_rfc3339(ms / 1_000, ((ms % 1_000) * 1_000_000) as u32)
    };
    let decision_file = record("decision.json");
    let intact_decision = fs::read(&decision_file).unwrap();
    for bad_ms in [created_ms - 1, expires_ms] {
        let mut edited = read_json(&decision_file);
        edited["decided_unix_ms"] = Value::from(bad_ms);
        edited["decided_at"] = Value::from(format_ms(bad_ms));
        fs::write(&decision_file, serde_json::to_vec(&edited).unwrap()).unwrap();
        let bad = review(&fx, &args);
        assert_eq!(bad["state"], "unknown", "approved out-of-window {bad_ms}");
        assert_eq!(
            bad["outcome"],
            "UNVERIFIED (incomplete or inconsistent evidence)"
        );
        assert_eq!(bad["audit"], "VERIFIED chain + linked hold only");
        assert_eq!(bad["ledger_lines_for_effect"], 0);
        fs::write(&decision_file, &intact_decision).unwrap();
    }
    assert_eq!(review(&fx, &args), approved);
    assert_eq!(
        pending::resume(&store, &id, &operator).unwrap().exit_code(),
        0
    );
    let original = fs::metadata(&fx.pending).unwrap().permissions();
    fs::set_permissions(&fx.pending, fs::Permissions::from_mode(0o500)).unwrap();
    let done = review(&fx, &args);
    fs::set_permissions(&fx.pending, original).unwrap();
    assert_eq!(done["state"], "applied");
    assert_eq!(done["ledger_lines_for_effect"], 1);
    assert_eq!(done["next"], "none (terminal)");
    // An intact completed record stays applied even when reopened after its proposal deadline.
    let old_now = SystemClock.now_unix_ms() - TTL - 60_000;
    let old_gate = self::gate(&fx, old_now);
    let (old_id, old_hash, _) = hold_body(&old_gate, "sess_fictional_hist", BODY2);
    let old_clock = FixedClock(old_now + 10);
    let old_op = op(&fx, &old_clock);
    assert_eq!(
        pending::approve(&store, &old_id, &old_hash, &old_op)
            .unwrap()
            .exit_code(),
        0
    );
    assert_eq!(
        pending::resume(&store, &old_id, &old_op)
            .unwrap()
            .exit_code(),
        0
    );
    let reopened_late = review(&fx, &["--id", &old_id, "--workspace", p(&fx.ws)]);
    assert_eq!(reopened_late["state"], "applied");
    assert_eq!(reopened_late["window"], "expired");
    assert_eq!(
        reopened_late["outcome"],
        "VERIFIED one SIMULATED local append"
    );
    // Out-of-window approval timestamps must also fail verification after completion.
    for bad_ms in [created_ms - 1, expires_ms] {
        let mut edited = read_json(&decision_file);
        edited["decided_unix_ms"] = Value::from(bad_ms);
        edited["decided_at"] = Value::from(format_ms(bad_ms));
        fs::write(&decision_file, serde_json::to_vec(&edited).unwrap()).unwrap();
        let bad = review(&fx, &args);
        assert_eq!(bad["state"], "unknown", "completed out-of-window {bad_ms}");
        assert_eq!(
            bad["outcome"],
            "UNVERIFIED (incomplete or inconsistent evidence)"
        );
        assert_eq!(bad["audit"], "VERIFIED chain + linked hold only");
        assert_eq!(bad["ledger_lines_for_effect"], 1);
        fs::write(&decision_file, &intact_decision).unwrap();
    }
    assert_eq!(review(&fx, &args), done);
    // The receipts must name the bound mock sink and ledger. Each mutation changes one field.
    let (effect, completed) = (record("effect.json"), record("completed.json"));
    let intact = (fs::read(&effect).unwrap(), fs::read(&completed).unwrap());
    for (name, key) in [
        ("completed.json", "sink"),
        ("completed.json", "ledger_file"),
        ("effect.json", "ledger_file"),
    ] {
        for wrong in [Value::from("other"), Value::Null] {
            let mut value = read_json(&record(name));
            value[key] = wrong;
            fs::write(record(name), serde_json::to_vec(&value).unwrap()).unwrap();
            if name == "effect.json" {
                // Re-link the receipt so only the ledger name is wrong.
                let mut receipt = read_json(&completed);
                receipt["effect_file_sha256"] = sha256_hex(&fs::read(&effect).unwrap()).into();
                fs::write(&completed, serde_json::to_vec(&receipt).unwrap()).unwrap();
            }
            let bad = review(&fx, &args);
            assert_eq!(bad["state"], "unknown", "{name} {key}");
            assert_eq!(
                bad["outcome"],
                "UNVERIFIED (incomplete or inconsistent evidence)"
            );
            fs::write(&effect, &intact.0).unwrap();
            fs::write(&completed, &intact.1).unwrap();
        }
    }
    assert_eq!(review(&fx, &args), done);
    // Every record must agree with itself. The receipt is re-linked after a claim edit, so
    // only the edited field is wrong.
    for (name, key, wrong) in [
        ("committed.json", "audit_recorded", Value::from(false)),
        (
            "committed.json",
            "audit_event_type",
            Value::from("taint_sink_denied"),
        ),
        ("committed.json", "audit_event_type", Value::Null),
        ("committed.json", "label", Value::from("LIVE")),
        ("committed.json", "committed_unix_ms", Value::Null),
        ("committed.json", "committed_at", Value::from("yesterday")),
        ("decision.json", "kind", Value::from("refused")),
        ("decision.json", "label", Value::from("LIVE")),
        ("decision.json", "decided_unix_ms", Value::Null),
        ("decision.json", "decided_unix_ms", Value::from(0)),
        ("decision.json", "decided_at", Value::Null),
        ("effect.json", "label", Value::from("LIVE")),
        ("effect.json", "claimed_at", Value::from("yesterday")),
        ("completed.json", "label", Value::from("LIVE")),
        ("completed.json", "completed_unix_ms", Value::from(0)),
        ("completed.json", "completed_unix_ms", Value::Null),
        ("completed.json", "completed_at", Value::from("yesterday")),
    ] {
        let file = record(name);
        let original = fs::read(&file).unwrap();
        let receipt = fs::read(&completed).unwrap();
        let mut value = read_json(&file);
        if wrong.is_null() && key == "audit_event_type" {
            value.as_object_mut().unwrap().remove(key);
        } else {
            value[key] = wrong;
        }
        fs::write(&file, serde_json::to_vec(&value).unwrap()).unwrap();
        if name == "effect.json" {
            let mut linked = read_json(&completed);
            linked["effect_file_sha256"] = sha256_hex(&fs::read(&effect).unwrap()).into();
            fs::write(&completed, serde_json::to_vec(&linked).unwrap()).unwrap();
        }
        let bad = review(&fx, &args);
        assert_eq!(bad["state"], "unknown", "{name} {key}");
        assert_eq!(
            bad["outcome"],
            "UNVERIFIED (incomplete or inconsistent evidence)"
        );
        assert_eq!(bad["audit"], "VERIFIED chain + linked hold only");
        assert_eq!(bad["ledger_lines_for_effect"], 1);
        assert!(!bad.to_string().contains("1970-01-01"));
        fs::write(&completed, receipt).unwrap();
        fs::write(&file, original).unwrap();
    }
    // A consistent receipt still cannot predate its claim.
    let mut early = read_json(&completed);
    early["completed_unix_ms"] = Value::from(1_000);
    early["completed_at"] = "1970-01-01T00:00:01.000000000Z".into();
    fs::write(&completed, serde_json::to_vec(&early).unwrap()).unwrap();
    assert_eq!(review(&fx, &args)["state"], "unknown");
    fs::write(&completed, &intact.1).unwrap();
    assert_eq!(review(&fx, &args), done);
    // Missing ledger must stay missing. The completion receipt alone proves no write.
    fs::remove_file(fx.sink.join(LEDGER_FILE)).unwrap();
    let missing = review(&fx, &args);
    assert_eq!(missing["state"], "unknown");
    assert_eq!(missing["outcome"], "UNKNOWN (ledger unavailable)");
}

#[test]
fn pending_review_filters_and_lazy_states_never_persist() {
    let fx = fixture();
    fs::write(&fx.audit, "").unwrap();
    let now = SystemClock.now_unix_ms();
    let (old, _, _) = hold_body(&gate(&fx, now - TTL - 1), "older", BODY);
    let (new, _, _) = hold_body(&gate(&fx, now), "newer", BODY2);
    let expired = review(&fx, &["--session", "older", "--audit", p(&fx.audit)]);
    assert_eq!(expired["pending_id"], old);
    assert_eq!(expired["state"], "expired");
    assert_eq!(expired["recorded_state"], "pending");
    assert!(expired["audit"].as_str().unwrap().starts_with("UNVERIFIED"));
    let latest = review(&fx, &["--latest", "--window-minutes", "1"]);
    assert_eq!(latest["pending_id"], new);
    assert_eq!(latest["audit"], "UNKNOWN (audit not supplied)");
    fs::write(fx.ws.join("fictional-repo/README.md"), README_AFTER).unwrap();
    let stale = review(&fx, &["--workspace", p(&fx.ws)]);
    assert_eq!(stale["drift"], "changed");
    assert_eq!(stale["state"], "stale");
    assert_eq!(stale["recorded_state"], "pending");
    let before = review_snapshot(&fx);
    let out = cli(
        &fx,
        &[
            "pending",
            "review",
            "--pending-store",
            p(&fx.pending),
            "--id",
            &old,
            "--window-minutes",
            "1",
        ],
    );
    assert!(!out.status.success());
    assert_eq!(before, review_snapshot(&fx));
}
