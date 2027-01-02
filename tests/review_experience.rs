//! Defensive functional tests for the read-only `taintlock review` command.
//!
//! Benign and offline only: fictional strings, temporary directories and an in-process IPC
//! server on a temporary Unix socket. No test executes `gh`/`git`/`ssh`, contacts a network
//! or uses a real credential.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use serde_json::{json, Value};
use tempfile::{tempdir, TempDir};

use taintlock::audit::{
    compute_record_hash, AuditDecision, AuditEvent, AuditLogger, AuditRecord, AuditSurface,
    OwaspTag, GENESIS_PREV_HASH,
};
use taintlock::config::Config;
use taintlock::ipc::{IpcClient, IpcServer};
use taintlock::lockfile::sha256_hex;
use taintlock::pending::{
    self, Clock, FixedClock, HoldConfig, Operator, PendingHoldGate, PendingStore, SystemClock,
    LEDGER_FILE,
};
use taintlock::taint::{
    ApprovalGate, NonInteractiveDenyGate, SinkAction, SinkKind, TaintEngine, TaintEventRecord,
    TaintSnapshot,
};

const TTL: u64 = 3_600_000;
const SESSION: &str = "sess_fictional0001";
const SOURCE: &str = "demo_notes.read_external_issue";
const FILE_BODY: &str = "fictional-file-body-marker";
// Assembled at run time from inert text; not a credential.
const FAKE_TOKEN_TAIL: &str = "FICTIONALFICTIONAL0000";
const NO_COMPLETION: &str = "approved — NO completion evidence (approval alone sends nothing)";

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
    let base = root.path().join("home/fictional-person");
    let ws = base.join("ws");
    let tmp = base.join("session-tmp");
    fs::create_dir_all(ws.join("docs")).unwrap();
    fs::create_dir_all(&tmp).unwrap();
    fs::write(ws.join("docs/README.md"), "before\n").unwrap();
    Fixture {
        pending: base.join("pending"),
        sink: base.join("mock-sink"),
        audit: base.join("audit.jsonl"),
        ws,
        tmp,
        root,
    }
}

fn p(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn argv(body: &str) -> Vec<String> {
    ["issue", "comment", "42", "--body", body]
        .map(str::to_string)
        .to_vec()
}

fn action(argv: &[String]) -> SinkAction {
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

fn gate(fx: &Fixture, now: u64) -> PendingHoldGate {
    PendingHoldGate::new(
        HoldConfig {
            pending_dir: fx.pending.clone(),
            mock_sink_dir: fx.sink.clone(),
            workspace: fx.ws.clone(),
            tmp_root: fx.tmp.clone(),
            audit_path: Some(fx.audit.clone()),
            ttl_ms: TTL,
            job_key: None,
        },
        Box::new(FixedClock(now)),
    )
    .unwrap()
}

/// One committed hold written without an audit event.
fn hold(gate: &PendingHoldGate, session: &str, body: &str) -> (String, String) {
    let argv = argv(body);
    let action = action(&argv);
    let snapshot = TaintSnapshot {
        clean: false,
        untrusted_read: true,
        sensitive_read: false,
        sources: vec![TaintEventRecord {
            label: "UNTRUSTED_READ".into(),
            surface: AuditSurface::Mcp,
            source: SOURCE.into(),
            timestamp: "2026-01-01T00:00:00.000000000Z".into(),
        }],
    };
    let receipt = gate
        .create_held(
            session,
            &action,
            &action.action_sha256(),
            Some(&argv),
            &snapshot,
        )
        .unwrap();
    gate.commit(&receipt.pending_id).unwrap();
    (receipt.pending_id, receipt.proposal_sha256)
}

fn log(logger: &Mutex<AuditLogger>, session: &str, kind: &str, details: Value) {
    logger
        .lock()
        .unwrap()
        .append(AuditEvent {
            session_id: session.into(),
            surface: if kind.starts_with("mcp") {
                AuditSurface::Mcp
            } else {
                AuditSurface::Sandbox
            },
            event_type: kind.into(),
            owasp_tag: OwaspTag::None,
            decision: AuditDecision::Info,
            details,
            timestamp: None,
        })
        .unwrap();
}

/// A whole audited session: MCP read, local edit, one gated `gh` action, clean exit.
async fn session(fx: &Fixture, gate: Arc<dyn ApprovalGate>, body: &str) -> Option<String> {
    let cfg =
        Config::from_yaml_str(&Config::starter_yaml(taintlock::config::AuthMode::ApiKey)).unwrap();
    let audit = Arc::new(Mutex::new(AuditLogger::open(&fx.audit).unwrap()));
    log(
        &audit,
        SESSION,
        "session_start",
        json!({"workspace": p(&fx.ws)}),
    );
    let handle = IpcServer::start(
        fx.root.path().join("s.sock"),
        Arc::new(TaintEngine::new(&cfg).unwrap()),
        gate,
        Some(Arc::clone(&audit)),
        SESSION,
    )
    .await
    .unwrap();
    let client = IpcClient::new(handle.socket_path(), handle.client_token());
    log(
        &audit,
        SESSION,
        "mcp_untrusted_read",
        json!({"server": "demo_notes", "tool": "read_external_issue", "source": SOURCE}),
    );
    client
        .mark_untrusted(AuditSurface::Mcp, SOURCE)
        .await
        .unwrap();
    fs::write(fx.ws.join("docs/README.md"), format!("{FILE_BODY}\n")).unwrap();
    let argv = argv(body);
    let resp = client
        .check_shell_sink(action(&argv), argv.clone())
        .await
        .unwrap();
    assert_eq!(resp.allowed, Some(false));
    handle.shutdown().await;
    log(&audit, SESSION, "session_end", json!({"exit_code": 0}));
    resp.pending_id
}

fn cli(fx: &Fixture, args: &[&str]) -> Output {
    cli_in(fx, &fx.tmp, args)
}

fn cli_in(fx: &Fixture, cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_taintlock"))
        .current_dir(cwd)
        .arg("review")
        .args(args)
        .env("HOME", fx.root.path().join("home/fictional-person"))
        .env("TMPDIR", &fx.tmp)
        .output()
        .unwrap()
}

/// SHA-256 of every file and mtime of every path under the fixture.
fn snapshot(fx: &Fixture) -> BTreeMap<PathBuf, (SystemTime, String)> {
    let mut out = BTreeMap::new();
    let mut stack = vec![fx.root.path().to_path_buf()];
    while let Some(path) = stack.pop() {
        let meta = fs::symlink_metadata(&path).unwrap();
        let digest = if meta.is_dir() {
            stack.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
            "directory".to_string()
        } else if meta.is_file() {
            sha256_hex(&fs::read(&path).unwrap())
        } else {
            "other".to_string()
        };
        out.insert(path, (meta.modified().unwrap(), digest));
    }
    out
}

/// Run twice; both runs must succeed and change nothing at all.
fn text(fx: &Fixture, args: &[&str]) -> String {
    let before = snapshot(fx);
    let mut last = String::new();
    for _ in 0..2 {
        let out = cli(fx, args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(before, snapshot(fx), "review must not write: {args:?}");
        last = String::from_utf8(out.stdout).unwrap();
        assert!(!last.contains('\u{1b}'), "no terminal escapes");
    }
    last
}

fn json_of(fx: &Fixture, args: &[&str]) -> Value {
    let mut all = args.to_vec();
    all.push("--json");
    let v: Value = serde_json::from_str(&text(fx, &all)).unwrap();
    assert_eq!(v["review_schema_version"], 1);
    assert_eq!(v["read_only"], true);
    v
}

fn fails(fx: &Fixture, args: &[&str]) -> String {
    let before = snapshot(fx);
    let out = cli(fx, args);
    assert_eq!(out.status.code(), Some(1), "{args:?}");
    assert_eq!(before, snapshot(fx));
    assert!(out.stdout.is_empty());
    String::from_utf8(out.stderr).unwrap()
}

fn now() -> u64 {
    SystemClock.now_unix_ms()
}

fn op(fx: &Fixture) -> Operator<'_> {
    Operator::new(&SystemClock).with_sink(&fx.sink)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lifecycle_answers_link_sources_and_never_call_approval_completion() {
    let fx = fixture();
    let id = session(&fx, Arc::new(gate(&fx, now())), "fictional status")
        .await
        .unwrap();
    let full = [
        "--pending-store",
        p(&fx.pending),
        "--audit",
        p(&fx.audit),
        "--workspace",
        p(&fx.ws),
        "--no-color",
    ];

    let held = json_of(&fx, &full);
    assert_eq!(held["status"], "pending");
    assert_eq!(held["pending_id"], id.as_str());
    let answers = &held["answers"];
    assert_eq!(
        answers["what_changed"]["edits"][0]["path"],
        "docs/README.md"
    );
    assert_eq!(answers["what_changed"]["edits"][0]["change"], "modified");
    assert_eq!(answers["what_changed"]["drift"], "unchanged");
    let sources = &held["provenance"]["observed_sources"];
    assert_eq!(sources[0]["event_type"], "mcp_untrusted_read");
    assert_eq!(sources[0]["source"], SOURCE);
    assert_eq!(sources[0]["surface"], "mcp");
    assert_eq!(sources[0]["audit_seq"], 1);
    assert!(sources[0]["timestamp"].is_string());
    let decision = &held["provenance"]["decision"];
    assert_eq!(decision["audit_seq"], 3);
    assert_eq!(decision["observed_source_seqs"], json!([1, 2]));
    let rule = &held["provenance"]["policy_rule"];
    assert_eq!(rule["rule"], "taint.on_untrusted_read.shell_network_write");
    assert_eq!(rule["value"], "prompt");
    assert_eq!(rule["basis"], "recorded");
    assert_eq!(rule["policy_rule_id"], "untrusted_sink_prompt");
    assert!(held["provenance"]["scope"]
        .as_str()
        .unwrap()
        .contains("does not prove"));

    let screen = text(&fx, &full);
    let hash = answers["needs_review"]["proposal_sha256"].as_str().unwrap();
    for expected in [
        "STATUS   pending — nothing sent",
        "1. What changed locally?",
        "2. What still needs me, and why?",
        "3. What actually happened after approval?",
        "4. What evidence is missing",
        "Saved file edits do not show that the task was completed.",
        SOURCE,
        "\"--body\" \"fictional status\"",
        hash,
    ] {
        assert!(screen.contains(expected), "missing {expected:?}\n{screen}");
    }

    let store = PendingStore::open(&fx.pending).unwrap();
    pending::approve(&store, &id, hash, &op(&fx)).unwrap();
    let approved = json_of(&fx, &full);
    assert_eq!(approved["status"], "approved");
    assert_eq!(approved["headline"], NO_COMPLETION);
    assert_eq!(
        approved["answers"]["after_approval"]["completion_evidence"],
        false
    );
    let screen = text(&fx, &full);
    assert!(screen.contains(NO_COMPLETION));
    assert!(!screen.contains("applied — VERIFIED"));

    // A mismatched or missing pending_id on an approval record must never be stated as
    // "Approved at ..." in review or handoff (before completion as well as after).
    let record_dir = fx.pending.join("records").join(&id);
    let decision_path = record_dir.join("decision.json");
    let approved_decision_bytes = fs::read(&decision_path).unwrap();
    let handoff_full = [&full[..], &["--handoff"]].concat();
    for (label, replacement) in [
        (
            "mismatched pending_id",
            Some(json!("pend_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")),
        ),
        ("missing pending_id", None),
    ] {
        let mut edited: Value = serde_json::from_slice(&approved_decision_bytes).unwrap();
        match replacement {
            Some(val) => {
                edited["pending_id"] = val;
            }
            None => {
                edited.as_object_mut().unwrap().remove("pending_id");
            }
        }
        fs::write(&decision_path, serde_json::to_vec(&edited).unwrap()).unwrap();
        let bad = json_of(&fx, &full);
        let bad_text = text(&fx, &full);
        let bad_handoff = json_of(&fx, &handoff_full);
        let bad_handoff_text = text(&fx, &handoff_full);
        assert_eq!(bad["status"], "unknown", "approved stage {label}");
        assert_eq!(bad["item"]["ledger_lines_for_effect"], 0);
        assert_eq!(bad["item"]["audit"], "VERIFIED chain + linked hold only");
        assert_eq!(
            bad["answers"]["after_approval"]["completion_evidence"],
            false
        );
        assert_eq!(bad["answers"]["after_approval"]["approved_at"], Value::Null);
        assert_eq!(
            bad_handoff["answers"]["after_approval"]["approved_at"],
            Value::Null
        );
        for rendered in [&bad_text, &bad_handoff_text] {
            assert!(!rendered.contains("Approved at "), "{label}\n{rendered}");
            assert!(
                rendered.contains("incomplete or inconsistent"),
                "{label}\n{rendered}"
            );
        }
        fs::write(&decision_path, &approved_decision_bytes).unwrap();
    }
    assert_eq!(json_of(&fx, &full)["status"], "approved");

    pending::resume(&store, &id, &op(&fx)).unwrap();
    let applied = json_of(&fx, &full);
    assert_eq!(applied["status"], "applied");
    assert_eq!(applied["item"]["ledger_lines_for_effect"], 1);
    assert!(text(&fx, &full).contains("applied — VERIFIED one SIMULATED local append"));

    // A receipt that names another sink or ledger proves nothing.
    let record = fx.pending.join("records").join(&id);
    for (name, key) in [
        ("completed.json", "sink"),
        ("completed.json", "ledger_file"),
        ("effect.json", "ledger_file"),
    ] {
        let file = record.join(name);
        let intact = fs::read(&file).unwrap();
        let mut value: Value = serde_json::from_slice(&intact).unwrap();
        value[key] = json!("other");
        fs::write(&file, serde_json::to_vec(&value).unwrap()).unwrap();
        let bad = json_of(&fx, &full);
        assert_eq!(bad["status"], "unknown", "{name} {key}");
        let after = &bad["answers"]["after_approval"];
        assert_eq!(after["completion_evidence"], false);
        assert_eq!(
            after["outcome"],
            "UNVERIFIED (incomplete or inconsistent evidence)"
        );
        fs::write(&file, intact).unwrap();
    }
    assert_eq!(json_of(&fx, &full)["status"], "applied");

    // One inconsistent field in any record removes the proof, and no time is invented.
    for (name, key, wrong, approval_verifies) in [
        ("committed.json", "audit_recorded", json!(false), true),
        ("decision.json", "kind", json!("refused"), false),
        ("decision.json", "decided_unix_ms", Value::Null, false),
        ("decision.json", "decided_unix_ms", json!(0), false),
        ("completed.json", "completed_unix_ms", json!(0), true),
        ("completed.json", "completed_at", json!("not a time"), true),
    ] {
        let file = record.join(name);
        let intact = fs::read(&file).unwrap();
        let mut value: Value = serde_json::from_slice(&intact).unwrap();
        value[key] = wrong;
        fs::write(&file, serde_json::to_vec(&value).unwrap()).unwrap();
        let bad = json_of(&fx, &full);
        assert_eq!(bad["status"], "unknown", "{name} {key}");
        let after = &bad["answers"]["after_approval"];
        assert_eq!(after["completion_evidence"], false);
        assert_eq!(after["approved_at"].is_string(), approval_verifies);
        let handoff = [&full[..], &["--handoff"]].concat();
        let list = [&full[..], &["--list"]].concat();
        for out in [
            bad.to_string(),
            text(&fx, &full),
            text(&fx, &handoff),
            json_of(&fx, &handoff).to_string(),
            text(&fx, &list),
        ] {
            assert!(!out.contains("1970-01-01"), "{name} {key}\n{out}");
            assert!(!out.contains("applied — VERIFIED"), "{name} {key}\n{out}");
        }
        fs::write(&file, intact).unwrap();
    }
    assert_eq!(json_of(&fx, &full)["status"], "applied");

    // Approvals recorded before proposal creation or at/after expiry are rejected before display.
    let proposal_json: Value =
        serde_json::from_slice(&fs::read(record.join("proposal.json")).unwrap()).unwrap();
    let created_ms = proposal_json["created_unix_ms"].as_u64().unwrap();
    let expires_ms = proposal_json["expires_unix_ms"].as_u64().unwrap();
    let decision_file = record.join("decision.json");
    let intact_decision = fs::read(&decision_file).unwrap();
    for bad_ms in [created_ms - 1, expires_ms] {
        let mut value: Value = serde_json::from_slice(&intact_decision).unwrap();
        value["decided_unix_ms"] = json!(bad_ms);
        value["decided_at"] = json!(taintlock::timeutil::format_unix_rfc3339(
            bad_ms / 1_000,
            ((bad_ms % 1_000) * 1_000_000) as u32,
        ));
        fs::write(&decision_file, serde_json::to_vec(&value).unwrap()).unwrap();
        let bad = json_of(&fx, &full);
        assert_eq!(bad["status"], "unknown", "bad approval window {bad_ms}");
        let after = &bad["answers"]["after_approval"];
        assert_eq!(after["completion_evidence"], false);
        assert_eq!(after["approved_at"], Value::Null);
        assert_eq!(
            after["outcome"],
            "UNVERIFIED (incomplete or inconsistent evidence)"
        );
        assert_eq!(bad["item"]["ledger_lines_for_effect"], 1);
        assert_eq!(bad["item"]["audit"], "VERIFIED chain + linked hold only");
        fs::write(&decision_file, &intact_decision).unwrap();
    }
    // Mismatched or missing pending_id on decision.json must also suppress approved_at
    // after completion, across review and handoff text/JSON, while keeping count 1 and audit.
    for (label, replacement) in [
        (
            "mismatched pending_id",
            Some(json!("pend_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")),
        ),
        ("missing pending_id", None),
    ] {
        let mut value: Value = serde_json::from_slice(&intact_decision).unwrap();
        match replacement {
            Some(val) => {
                value["pending_id"] = val;
            }
            None => {
                value.as_object_mut().unwrap().remove("pending_id");
            }
        }
        fs::write(&decision_file, serde_json::to_vec(&value).unwrap()).unwrap();
        let bad = json_of(&fx, &full);
        let bad_text = text(&fx, &full);
        let bad_handoff = json_of(&fx, &handoff_full);
        let bad_handoff_text = text(&fx, &handoff_full);
        assert_eq!(bad["status"], "unknown", "completed stage {label}");
        assert_eq!(bad["item"]["ledger_lines_for_effect"], 1);
        assert_eq!(bad["item"]["audit"], "VERIFIED chain + linked hold only");
        assert_eq!(
            bad["answers"]["after_approval"]["completion_evidence"],
            false
        );
        assert_eq!(bad["answers"]["after_approval"]["approved_at"], Value::Null);
        assert_eq!(
            bad_handoff["answers"]["after_approval"]["approved_at"],
            Value::Null
        );
        for rendered in [&bad_text, &bad_handoff_text] {
            assert!(!rendered.contains("Approved at "), "{label}\n{rendered}");
            assert!(
                rendered.contains("incomplete or inconsistent"),
                "{label}\n{rendered}"
            );
        }
        fs::write(&decision_file, &intact_decision).unwrap();
    }
    assert_eq!(json_of(&fx, &full)["status"], "applied");

    // Losing the ledger removes the proof, so the claim must go too.
    fs::remove_file(fx.sink.join(LEDGER_FILE)).unwrap();
    let lost = json_of(&fx, &full);
    assert_eq!(lost["status"], "unknown");
    assert_eq!(
        lost["answers"]["after_approval"]["completion_evidence"],
        false
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_corrupt_and_unlinked_audits_are_reported_not_trusted() {
    let fx = fixture();
    session(&fx, Arc::new(gate(&fx, now())), "fictional status").await;
    let store = ["--pending-store", p(&fx.pending)];

    let bare = json_of(&fx, &store);
    assert_eq!(bare["provenance"]["decision"], Value::Null);
    assert_eq!(
        bare["provenance"]["observed_sources"][0]["audit_seq"],
        Value::Null
    );
    assert!(bare["answers"]["missing_evidence"]
        .to_string()
        .contains("audit not supplied"));

    let copy = fx.root.path().join("copied.jsonl");
    fs::copy(&fx.audit, &copy).unwrap();
    let unlinked = json_of(&fx, &[store[0], store[1], "--audit", p(&copy)]);
    assert_eq!(unlinked["provenance"]["decision"], Value::Null);

    let tampered =
        fs::read_to_string(&fx.audit)
            .unwrap()
            .replacen(SOURCE, "demo_notes.other_tool", 1);
    fs::write(&fx.audit, tampered).unwrap();
    let args = [store[0], store[1], "--audit", p(&fx.audit)];
    let corrupt = json_of(&fx, &args);
    assert_eq!(corrupt["item"]["audit"], "UNVERIFIED (audit chain failed)");
    assert_eq!(corrupt["provenance"]["decision"], Value::Null);
    assert!(corrupt["audit"]["sessions"].as_array().unwrap().is_empty());
    let next = corrupt["answers"]["next_steps"].to_string();
    assert!(next.contains("Do not approve") && !next.contains("pending approve"));
    assert!(fails(&fx, &["--audit", p(&fx.audit)]).contains("did not verify"));
    assert!(fails(&fx, &["--audit", p(&fx.audit), "--list"]).contains("did not verify"));
    assert!(text(&fx, &args).contains("WARNING  the supplied audit"));
}

#[test]
fn list_and_inspect_cover_sessions_states_and_corrupt_records() {
    let fx = fixture();
    let t = now();
    let (expired, _) = hold(&gate(&fx, t - TTL - 60_000), "sess-old", "one");
    let live = gate(&fx, t);
    let ids: Vec<(String, String)> = ["two", "three", "four", "five", "six"]
        .iter()
        .map(|body| hold(&live, "sess-new", body))
        .collect();
    let store = PendingStore::open(&fx.pending).unwrap();
    let op = op(&fx);
    pending::refuse(&store, &ids[0].0, &op).unwrap();
    pending::cancel(&store, &ids[1].0, &op).unwrap();
    pending::approve(&store, &ids[2].0, &ids[2].1, &op).unwrap();
    pending::approve(&store, &ids[4].0, &ids[4].1, &op).unwrap();
    pending::refuse(&store, &ids[4].0, &op).unwrap();
    let base = ["--pending-dir", p(&fx.pending)];

    let list = json_of(&fx, &[base[0], base[1], "--list"]);
    let status = |v: &Value, id: &str| {
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["pending_id"] == id)
            .unwrap()["status"]
            .clone()
    };
    let rows = [
        (&expired, "expired"),
        (&ids[0].0, "refused"),
        (&ids[1].0, "cancelled"),
        (&ids[2].0, "approved"),
        (&ids[3].0, "pending"),
        (&ids[4].0, "refused"),
    ];
    for (id, expected) in rows {
        assert_eq!(status(&list, id), expected);
        let one = json_of(&fx, &[base[0], base[1], "--id", id]);
        assert_eq!(one["pending_id"], id.as_str());
        assert_eq!(one["status"], expected);
        assert_eq!(
            one["answers"]["after_approval"]["completion_evidence"],
            false
        );
    }
    let screen = text(&fx, &[base[0], base[1], "--list"]);
    assert!(screen.contains("6 item(s), 2 waiting for you, 0 unverified"));
    assert!(screen.contains(NO_COMPLETION));
    let refused = text(&fx, &[base[0], base[1], "--id", &ids[0].0]);
    assert!(refused.contains("refused — nothing sent; local edits preserved"));
    let revoked = json_of(&fx, &[base[0], base[1], "--id", &ids[4].0]);
    assert!(revoked["headline"]
        .as_str()
        .unwrap()
        .contains("earlier approval was never applied"));

    let old = json_of(
        &fx,
        &[base[0], base[1], "--list", "--session-id", "sess-old"],
    );
    assert_eq!(old["items"].as_array().unwrap().len(), 1);
    let recent = json_of(&fx, &[base[0], base[1], "--list", "--window-minutes", "30"]);
    assert_eq!(recent["items"].as_array().unwrap().len(), 5);
    let none = json_of(&fx, &[base[0], base[1], "--session", "sess-absent"]);
    assert_eq!(none["status"], "none");
    assert_eq!(none["pending_id"], Value::Null);

    // Drift makes open records stale and leaves closed ones alone.
    fs::write(fx.ws.join("docs/README.md"), "later edit\n").unwrap();
    let drifted = json_of(&fx, &[base[0], base[1], "--list", "--workspace", p(&fx.ws)]);
    assert_eq!(status(&drifted, &ids[3].0), "stale");
    assert_eq!(status(&drifted, &ids[2].0), "stale");
    assert_eq!(status(&drifted, &ids[0].0), "refused");

    // One damaged record is flagged; it neither hides the others nor becomes actionable.
    let file = fx
        .pending
        .join("records")
        .join(&ids[3].0)
        .join("proposal.json");
    let damaged = fs::read_to_string(&file)
        .unwrap()
        .replacen("five", "5ive", 1);
    fs::write(&file, damaged).unwrap();
    let list = json_of(&fx, &[base[0], base[1], "--list"]);
    assert_eq!(status(&list, &ids[3].0), "unknown");
    assert_eq!(status(&list, &ids[2].0), "approved");
    let default = json_of(&fx, &base);
    assert_eq!(default["other_items"]["unverified"], 1);
    let one = json_of(&fx, &[base[0], base[1], "--id", &ids[3].0]);
    assert_eq!(one["status"], "unknown");
    assert!(!one["answers"]["next_steps"]
        .to_string()
        .contains("pending approve"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_only_explains_denied_and_clean_sessions_without_a_pending_record() {
    let fx = fixture();
    let held = session(&fx, Arc::new(NonInteractiveDenyGate), "fictional status").await;
    assert_eq!(held, None);
    let audit = ["--audit", p(&fx.audit)];
    let denied = json_of(&fx, &audit);
    assert_eq!(denied["status"], "none");
    assert_eq!(denied["pending_id"], Value::Null);
    assert_eq!(denied["item"], Value::Null);
    let s = &denied["audit"]["sessions"][0];
    assert_eq!(s["ended"], "command exited with code 0");
    let d = &s["decisions"][0];
    assert_eq!(d["outcome"], "denied");
    assert_eq!(d["observed_source_seqs"], json!([1, 2]));
    assert_eq!(
        d["policy_rule"]["rule"],
        "taint.on_untrusted_read.shell_network_write"
    );
    // The policy said prompt; the non-interactive gate then refused. Both are recorded.
    assert_eq!(d["policy_rule"]["value"], "prompt");
    assert_eq!(d["policy_rule"]["basis"], "recorded");
    let screen = text(&fx, &audit);
    assert!(screen.contains("1 action(s) were denied"));
    assert!(screen.contains("1 of them: stopped by a prompt rule"));
    assert!(!screen.contains("does not record which"));
    assert!(screen.contains("does not show that the task was completed"));

    let logger = Mutex::new(AuditLogger::open(&fx.audit).unwrap());
    log(&logger, "sess-clean", "session_start", json!({}));
    log(
        &logger,
        "sess-clean",
        "session_end",
        json!({"exit_code": 0}),
    );
    drop(logger);
    PendingStore::create(&fx.pending).unwrap();
    let both = [
        "--pending-store",
        p(&fx.pending),
        audit[0],
        audit[1],
        "--latest",
    ];
    let clean = json_of(&fx, &both);
    assert_eq!(clean["audit"]["sessions_total"], 2);
    assert_eq!(clean["audit"]["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(clean["audit"]["sessions"][0]["session_id"], "sess-clean");
    let screen = text(&fx, &both);
    assert!(screen.contains("nothing is waiting for your approval"));
    assert!(screen.contains("No action was denied in the sessions shown."));
    assert!(screen.contains("No untrusted or sensitive read was recorded."));

    let empty = text(&fx, &["--pending-store", p(&fx.pending)]);
    assert!(empty.contains("this store is empty"));
}

/// An audited session in which a prompt rule asked about every one of these records.
fn prompted(kinds: &[&str]) -> Fixture {
    let fx = fixture();
    let logger = Mutex::new(AuditLogger::open(&fx.audit).unwrap());
    log(&logger, SESSION, "session_start", json!({}));
    for &kind in kinds {
        let decision = match kind {
            "taint_sink_approved_once" => AuditDecision::Allow,
            _ => AuditDecision::Deny,
        };
        let event = AuditEvent {
            session_id: SESSION.into(),
            surface: AuditSurface::Shell,
            event_type: kind.into(),
            owasp_tag: OwaspTag::None,
            decision,
            details: json!({
                "target": "gh", "method": "issue", "path": "issue comment 42",
                "pre_human_verdict": "prompt", "policy_rule": "untrusted_sink_prompt",
                "sink_kind": "shell_network_write", "taint_state_seq": 1,
            }),
            timestamp: None,
        };
        logger.lock().unwrap().append(event).unwrap();
    }
    fx
}

#[test]
fn an_approval_without_effect_is_told_from_one_that_was_given() {
    let fx = prompted(&[
        "taint_sink_approval_late",
        "taint_sink_approved_once",
        "taint_sink_approval_undelivered",
    ]);
    let audit = ["--audit", p(&fx.audit)];
    let found = json_of(&fx, &audit);
    let decisions = found["audit"]["sessions"][0]["decisions"].clone();
    let outcomes: Vec<&str> = decisions
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["outcome"].as_str().unwrap())
        .collect();
    assert_eq!(
        outcomes,
        [
            "denied",
            "approved_once_in_session",
            "approval_not_delivered"
        ]
    );
    let screen = text(&fx, &audit);
    assert!(screen.contains("1 action(s) were denied"), "{screen}");
    assert!(screen.contains(LATE_ONLY), "{screen}");
    assert!(screen.contains("1 action(s) were approved once"));
    assert!(screen.contains(UNDELIVERED_ONLY), "{screen}");
    let handoff = text(&fx, &[&audit[..], &["--handoff", "--json"]].concat());
    for kind in [
        "taint_sink_approval_late",
        "taint_sink_approval_undelivered",
    ] {
        assert!(handoff.contains(kind), "{handoff}");
    }
}

const LATE_ONLY: &str = "1 of them: approved by a person only after the caller had stopped waiting, so that approval had no effect.";
const UNDELIVERED_ONLY: &str =
    "1 of these approvals could not be delivered: the caller had gone, so it did not act on it.";

/// What is said about one approval must not deny another one of the same session.
#[test]
fn a_late_approval_does_not_hide_one_that_was_delivered() {
    let fx = prompted(&[
        "taint_sink_approved_once",
        "taint_sink_approval_late",
        "taint_sink_denied",
        "taint_sink_approved_once",
        "taint_sink_approval_undelivered",
    ]);
    let audit = ["--audit", p(&fx.audit)];
    for args in [&audit[..], &[&audit[..], &["--handoff"]].concat()] {
        let screen = text(&fx, args);
        assert!(!screen.contains("no approval took effect"), "{screen}");
        for said in [
            "2 action(s) were denied",
            "1 of them: stopped by a prompt rule: the policy asked for a person, and no approval was given for them.",
            LATE_ONLY,
            "2 action(s) were approved once",
            UNDELIVERED_ONLY,
        ] {
            assert!(screen.contains(said), "missing {said:?}\n{screen}");
        }
    }

    // Without a correction there is nothing to say about delivery.
    let fx = prompted(&["taint_sink_approved_once"]);
    let screen = text(&fx, &["--audit", p(&fx.audit)]);
    assert!(screen.contains("1 action(s) were approved once"));
    assert!(!screen.contains("delivered"), "{screen}");
}

#[test]
fn trusted_reads_are_shown_and_recorded_verdicts_are_preferred() {
    let fx = fixture();
    let logger = Mutex::new(AuditLogger::open(&fx.audit).unwrap());
    let read = |session: &str, source: &str, class: &str| {
        let details = json!({
            "source": source, "classification": class, "raised_state": class == "untrusted",
        });
        let kind = "source_read_observed";
        log(&logger, session, kind, details);
    };
    let decide = |session: &str, kind: &str, decision: AuditDecision, extra: Value| {
        let mut details = json!({"target": "gh", "method": "issue", "path": "issue comment 42"});
        let extra = extra.as_object().unwrap().clone();
        details.as_object_mut().unwrap().extend(extra);
        logger
            .lock()
            .unwrap()
            .append(AuditEvent {
                session_id: session.into(),
                surface: AuditSurface::Shell,
                event_type: kind.into(),
                owasp_tag: OwaspTag::None,
                decision,
                details,
                timestamp: None,
            })
            .unwrap();
    };
    let recorded = |verdict: &str, rule: &str| {
        json!({
            "pre_human_verdict": verdict, "policy_rule": rule,
            "sink_kind": "shell_network_write",
        })
    };
    read("sess-trusted", "demo_notes.read_project_note", "trusted");
    let allowed = recorded("allow", "clean_session_allow");
    let kind = "taint_sink_allowed";
    decide("sess-trusted", kind, AuditDecision::Allow, allowed);

    read("sess-denied", "demo_notes.read_project_note", "trusted");
    read("sess-denied", SOURCE, "untrusted");
    let details = json!({ "source": SOURCE });
    log(&logger, "sess-denied", "mcp_untrusted_read", details);
    for extra in [
        recorded("deny", "untrusted_sink_deny"),
        recorded("prompt", "untrusted_sink_prompt"),
        json!({}),
    ] {
        let kind = "taint_sink_denied";
        decide("sess-denied", kind, AuditDecision::Deny, extra);
    }
    drop(logger);

    let one = |id: &str| json_of(&fx, &["--audit", p(&fx.audit), "--session", id]);
    let trusted = one("sess-trusted");
    let s = &trusted["audit"]["sessions"][0];
    let source = &s["observed_sources"][0];
    assert_eq!(source["event_type"], "source_read_observed");
    assert_eq!(source["source"], "demo_notes.read_project_note");
    assert_eq!(source["label"], "TRUSTED_OBSERVED");
    assert_eq!(source["raised_state"], false);
    let rule = &s["decisions"][0]["policy_rule"];
    assert_eq!(rule["value"], "allow");
    assert_eq!(rule["basis"], "recorded");
    assert_eq!(rule["policy_rule_id"], "clean_session_allow");
    let screen = text(&fx, &["--audit", p(&fx.audit), "--session", "sess-trusted"]);
    assert!(screen.contains("demo_notes.read_project_note -> TRUSTED_OBSERVED (audit #0"));
    assert!(screen.contains("clean_session_allow = allow (recorded"));
    assert!(screen.contains("No untrusted or sensitive read was recorded."));

    let denied = one("sess-denied");
    let s = &denied["audit"]["sessions"][0];
    let labels: Vec<&str> = s["observed_sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["label"].as_str().unwrap())
        .collect();
    assert_eq!(
        labels,
        ["TRUSTED_OBSERVED", "UNTRUSTED_OBSERVED", "UNTRUSTED_READ"]
    );
    let rules: Vec<(&str, &str)> = s["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            let rule = &d["policy_rule"];
            let path = "taint.on_untrusted_read.shell_network_write";
            assert_eq!(rule["rule"], path);
            (
                rule["value"].as_str().unwrap(),
                rule["basis"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        rules,
        [
            ("deny", "recorded"),
            ("prompt", "recorded"),
            // Older entries without the fields still get the labelled inference.
            ("deny, or prompt that was not approved", "inferred"),
        ]
    );
    let args = ["--audit", p(&fx.audit), "--session", "sess-denied"];
    let screen = text(&fx, &args);
    for expected in [
        "3 action(s) were denied",
        "1 of them: refused outright by a deny rule",
        "1 of them: stopped by a prompt rule",
        "1 of them: refused by a deny rule or an unapproved prompt",
    ] {
        assert!(screen.contains(expected), "missing {expected:?}\n{screen}");
    }
    // The three records of one untrusted read are one row; the trusted read is only counted.
    assert_eq!(screen.matches("   Observed  ").count(), 1);
    assert!(screen.contains("   Trusted   1 trusted read(s) observed (listed in the JSON output)"));

    // The handoff keeps the classification and hides the name.
    let handoff = json_of(&fx, &[&args[..], &["--handoff"]].concat());
    let safe = &handoff["sessions"][0]["observed_sources"][0];
    assert_eq!(safe["event_type"], "source_read_observed");
    assert_eq!(safe["label"], "TRUSTED_OBSERVED");
    assert!(!handoff.to_string().contains("read_project_note"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audited_hold_without_its_record_is_unknown_not_clear() {
    let fx = fixture();
    session(&fx, Arc::new(gate(&fx, now())), "fictional status").await;
    let v = json_of(&fx, &["--audit", p(&fx.audit)]);
    assert_eq!(v["status"], "unknown");
    assert_eq!(v["answers"]["needs_review"]["needed"], Value::Null);
    let list = json_of(&fx, &["--audit", p(&fx.audit), "--list"]);
    assert_eq!(list["status"], "unknown");
    let empty = fx.root.path().join("other-store");
    PendingStore::create(&empty).unwrap();
    let v = json_of(
        &fx,
        &["--audit", p(&fx.audit), "--pending-store", p(&empty)],
    );
    assert!(v["headline"]
        .as_str()
        .unwrap()
        .contains("missing from this store"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handoff_is_redacted_and_carries_no_authority() {
    let fx = fixture();
    let token = format!("{}_{FAKE_TOKEN_TAIL}", "ghp");
    let gate = gate(&fx, now());
    fs::write(fx.ws.join(format!("{token}.txt")), FILE_BODY).unwrap();
    let body = format!("private words {token} {}", p(&fx.ws.join("docs/README.md")));
    let id = session(&fx, Arc::new(gate), &body).await.unwrap();
    let logger = Mutex::new(AuditLogger::open(&fx.audit).unwrap());
    log(
        &logger,
        SESSION,
        "taint_marked_untrusted",
        json!({"source": format!("GET https://docs.example.test/u/fictional-person/{token}")}),
    );
    drop(logger);
    let item = [
        "--pending-store",
        p(&fx.pending),
        "--audit",
        p(&fx.audit),
        "--workspace",
        p(&fx.ws),
        "--handoff",
    ];
    let session_only = ["--audit", p(&fx.audit), "--handoff"];
    let mut outputs = Vec::new();
    for args in [&item[..], &session_only[..]] {
        outputs.push(text(&fx, args));
        outputs.push(json_of(&fx, args).to_string());
    }
    for out in &outputs {
        for private in [
            p(fx.root.path()),
            "fictional-person",
            FILE_BODY,
            FAKE_TOKEN_TAIL,
            "private words",
            "--body",
            "taintlock pending",
            "mock-sink",
            "docs/README.md",
            "docs.example.test",
            SOURCE,
            "demo_notes",
        ] {
            assert!(!out.contains(private), "handoff leaked {private:?}\n{out}");
        }
    }
    let v = json_of(&fx, &item);
    assert_eq!(v["kind"], "taintlock.review-handoff");
    assert_eq!(v["execution_authority"], "none");
    assert_eq!(v["pending_id"], id.as_str());
    let edits = v["what_changed"]["edited_paths"].to_string();
    assert_eq!(
        edits,
        r#"[{"change":"modified","path":"file-01"},{"change":"added","path":"file-02"}]"#
    );
    let needs = &v["still_needs_review"];
    assert_eq!(needs["needed"], true);
    assert_eq!(needs["action"]["operation"], "comment on a GitHub issue");
    assert_eq!(needs["action"]["argument_count"], 5);
    let source = &needs["observed_sources"][0];
    let alias = format!("mcp:source-{}", &sha256_hex(SOURCE.as_bytes())[..8]);
    assert_eq!(source["source"], alias.as_str());
    assert_eq!(source["surface"], "mcp");
    assert_eq!(source["event_type"], "mcp_untrusted_read");
    assert_eq!(source["audit_seq"], 1);
    assert_eq!(source["label"], "UNTRUSTED_READ");
    assert!(source["timestamp"].is_string());
    assert_eq!(needs["proposal_sha256"].as_str().unwrap().len(), 64);
    assert!(outputs[1].contains("\"http:source-"));

    let store = PendingStore::open(&fx.pending).unwrap();
    let hash = needs["proposal_sha256"].as_str().unwrap();
    pending::approve(&store, &id, hash, &op(&fx)).unwrap();
    assert!(text(&fx, &item).contains(NO_COMPLETION));
}

#[test]
fn handoff_describes_operations_without_spelling_a_command() {
    let fx = fixture();
    let g = gate(&fx, now());
    let cases = [
        (
            "gh",
            "issue comment 42 --body x",
            "comment on a GitHub issue",
        ),
        ("gh", "issue edit 42", "edit a GitHub issue"),
        ("gh", "pr create --title x", "create a GitHub pull request"),
        ("gh", "repo x", "GitHub repository operation"),
        ("gh", "api repos/x", "call the GitHub API"),
        ("gh", "secret-extension x", "GitHub network operation"),
        ("git", "push origin main", "push to a Git remote"),
        ("git", "fetch origin", "fetch from a Git remote"),
        ("git", "-C secret push", "Git network operation"),
        ("ssh", "host.example.test", "network shell operation"),
    ];
    let logger = Mutex::new(AuditLogger::open(&fx.audit).unwrap());
    let mut ids = Vec::new();
    for (tool, line, _) in cases {
        let argv: Vec<String> = line.split(' ').map(str::to_string).collect();
        let mut action = action(&argv);
        action.target = tool.to_string();
        action.summary = format!("{tool} {line}");
        let hash = action.action_sha256();
        let snapshot = TaintSnapshot {
            clean: false,
            untrusted_read: true,
            sensitive_read: false,
            sources: vec![],
        };
        let receipt = g
            .create_held("sess-one", &action, &hash, Some(&argv), &snapshot)
            .unwrap();
        g.commit(&receipt.pending_id).unwrap();
        ids.push(receipt.pending_id);
        logger
            .lock()
            .unwrap()
            .append(AuditEvent {
                session_id: SESSION.into(),
                surface: AuditSurface::Shell,
                event_type: "taint_sink_denied".into(),
                owasp_tag: OwaspTag::None,
                decision: AuditDecision::Deny,
                details: json!({"target": tool, "method": argv[0], "path": line}),
                timestamp: None,
            })
            .unwrap();
    }
    drop(logger);
    let store = ["--pending-store", p(&fx.pending), "--handoff", "--id"];
    let audit = ["--audit", p(&fx.audit), "--handoff"];
    let decisions = json_of(&fx, &audit)["sessions"][0]["decisions"].clone();
    let sessions = text(&fx, &audit);
    let mut outputs = vec![sessions.clone(), decisions.to_string()];
    for (i, (_, _, expected)) in cases.iter().enumerate() {
        let args = [&store[..], &[ids[i].as_str()]].concat();
        let v = json_of(&fx, &args);
        assert_eq!(v["still_needs_review"]["action"]["operation"], *expected);
        assert_eq!(decisions[i]["operation"], *expected);
        assert!(sessions.contains(&format!("denied: {expected} (audit #")));
        let screen = text(&fx, &args);
        assert!(screen.contains(&format!("   Action    {expected} (")));
        outputs.extend([screen, v.to_string()]);
    }
    for out in &outputs {
        for command in [
            "gh issue",
            "gh pr",
            "gh repo",
            "gh api",
            "git push",
            "git fetch",
            "git clone",
            "ssh ",
            "secret",
            "example.test",
            "origin",
        ] {
            assert!(!out.contains(command), "{command:?} in\n{out}");
        }
    }
}

#[test]
fn locators_are_discovered_in_a_bundle_and_errors_are_helpful() {
    let fx = fixture();
    let (id, _) = hold(&gate(&fx, now()), "sess-one", "one");
    let base = fx.pending.parent().unwrap();
    let found = json_of(&fx, &["--dir", p(base)]);
    assert_eq!(found["pending_id"], id.as_str());
    assert_eq!(found["answers"]["what_changed"]["drift"], "unchanged");

    let bundle = base.join("review-bundle.json");
    fs::write(&bundle, r#"{"pending_store": "pending"}"#).unwrap();
    assert_eq!(json_of(&fx, &["--dir", p(base)])["status"], "pending");
    fs::write(&bundle, r#"{"pending_store": "../../.."}"#).unwrap();
    assert!(fails(&fx, &["--dir", p(base)]).contains("outside --dir"));

    assert!(fails(&fx, &[]).contains("--pending-store <DIR>"));
    let absent = base.join("absent");
    let err = fails(&fx, &["--pending-store", p(&absent)]);
    assert!(err.contains("pending directory not found") && err.contains("--audit <FILE>"));
    assert!(!err.contains(p(fx.root.path())));
    assert!(fails(&fx, &["--dir", p(&fx.tmp)]).contains("nothing to review"));
    let unknown = format!("pend_{}", "0".repeat(32));
    assert!(
        fails(&fx, &["--pending-store", p(&fx.pending), "--id", &unknown])
            .contains("pending record not found")
    );
}

#[test]
fn a_redacted_snapshot_is_read_as_untrusted_data() {
    let fx = fixture();
    let (id, _) = hold(&gate(&fx, now()), "sess-one", "one");
    let handoff = json_of(&fx, &["--pending-store", p(&fx.pending), "--handoff"]);
    let dir = fx.root.path().join("shared");
    fs::create_dir(&dir).unwrap();
    let write = |name: &str, v: &Value| fs::write(dir.join(name), v.to_string()).unwrap();
    let bundle = json!({"mode": "redacted_snapshot", "handoff": "handoff.json"});
    write("review-bundle.json", &bundle);
    write("handoff.json", &handoff);
    let args = ["--dir", p(&dir)];
    let v = json_of(&fx, &args);
    assert_eq!(v["view"], "redacted_snapshot");
    assert_eq!(v["pending_id"], id.as_str());
    let by_id = [&args[..], &["--id", id.as_str()]].concat();
    assert_eq!(json_of(&fx, &by_id), v);
    let screen = text(&fx, &args);
    assert!(
        screen.contains("SNAPSHOT Read-only redacted snapshot. There is no local pending store")
    );

    // Options that need local records are refused rather than ignored.
    let other = format!("pend_{}", "0".repeat(32));
    for extra in [
        vec!["--list"],
        vec!["--workspace", "."],
        vec!["--id", &other],
    ] {
        assert!(fails(&fx, &[&args[..], &extra].concat()).contains("redacted snapshot"));
    }
    // Text from the file cannot control the terminal.
    let mut hostile = handoff.clone();
    hostile["headline"] = json!("x\u{1b}[2J");
    hostile["still_needs_review"]["action"]["argument_count"] = json!("\u{9b}2J");
    write("handoff.json", &hostile);
    assert!(!text(&fx, &args).contains(['\u{1b}', '\u{9b}']));

    for (key, wrong) in [
        ("kind", json!("other")),
        ("review_schema_version", json!(2)),
        ("execution_authority", json!("operator")),
        ("simulated", json!(false)),
    ] {
        let mut bad = handoff.clone();
        bad[key] = wrong;
        write("handoff.json", &bad);
        assert!(fails(&fx, &args).contains("not a readable TaintLock handoff"));
    }
    write("handoff.json", &handoff);
    for bad in [
        json!({"mode": "other", "handoff": "handoff.json"}),
        json!({"mode": "redacted_snapshot", "handoff": "handoff.json", "audit": "a"}),
    ] {
        write("review-bundle.json", &bad);
        assert!(fails(&fx, &args).contains("unsupported"));
    }
    write(
        "review-bundle.json",
        &json!({"mode": "redacted_snapshot", "handoff": "../home"}),
    );
    assert!(fails(&fx, &args).contains("outside --dir"));
}

#[test]
fn a_redacted_review_names_refused_mcp_server_messages() {
    let fx = fixture();
    let mut logger = AuditLogger::open(&fx.audit).unwrap();
    for (event_type, decision) in [
        ("mcp_unsolicited_response_dropped", AuditDecision::Deny),
        ("mcp_malformed_message_killed", AuditDecision::Kill),
        ("private_event_name", AuditDecision::Deny),
    ] {
        logger
            .append(AuditEvent {
                session_id: SESSION.into(),
                surface: AuditSurface::Mcp,
                event_type: event_type.into(),
                owasp_tag: OwaspTag::Asi04,
                decision,
                details: json!({"server": "brindle_payouts", "reason": "fictional"}),
                timestamp: None,
            })
            .unwrap();
    }
    drop(logger);

    let shown = |v: &Value| -> Vec<(String, String)> {
        let decisions = v["sessions"][0]["decisions"].as_array().unwrap();
        let field = |d: &Value, key: &str| d[key].as_str().unwrap().to_string();
        decisions
            .iter()
            .map(|d| (field(d, "event_type"), field(d, "outcome")))
            .collect()
    };
    let expected = [
        ("mcp_unsolicited_response_dropped", "denied"),
        ("mcp_malformed_message_killed", "killed"),
        ("other_event", "denied"),
    ]
    .map(|(event_type, outcome)| (event_type.to_string(), outcome.to_string()));

    let handoff = json_of(&fx, &["--audit", p(&fx.audit), "--handoff"]);
    assert_eq!(shown(&handoff), expected);
    assert!(!handoff.to_string().contains("brindle_payouts"));

    // The names also survive when the handoff is opened again as a redacted snapshot.
    let dir = fx.root.path().join("shared");
    fs::create_dir(&dir).unwrap();
    let bundle = json!({"mode": "redacted_snapshot", "handoff": "handoff.json"});
    fs::write(dir.join("review-bundle.json"), bundle.to_string()).unwrap();
    fs::write(dir.join("handoff.json"), handoff.to_string()).unwrap();
    let reopened = json_of(&fx, &["--dir", p(&dir)]);
    assert_eq!(reopened["view"], "redacted_snapshot");
    assert_eq!(shown(&reopened["snapshot"]), expected);
}

#[test]
fn discovery_rejects_ambiguity_and_links_that_leave_the_directory() {
    use std::os::unix::fs::symlink;
    let fx = fixture();
    let (id, _) = hold(&gate(&fx, now()), "sess-one", "one");
    let base = fx.pending.parent().unwrap().to_path_buf();
    let ok = |cwd: &Path, args: &[&str]| -> Value {
        let mut all = args.to_vec();
        all.push("--json");
        let out = cli_in(&fx, cwd, &all);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{err}");
        serde_json::from_slice(&out.stdout).unwrap()
    };
    // The same rules apply to --dir and to the implicit current directory.
    let both_fail = |expected: &str| {
        for (cwd, args) in [(&fx.tmp, vec!["--dir", p(&base)]), (&base, vec![])] {
            let out = cli_in(&fx, cwd, &args);
            assert_eq!(out.status.code(), Some(1));
            assert!(out.stdout.is_empty());
            let err = String::from_utf8(out.stderr).unwrap();
            assert!(err.contains(expected), "missing {expected:?} in {err}");
            assert!(!err.contains(p(&base)), "path in {err}");
        }
    };

    let bare = ok(&base, &[]);
    assert_eq!(bare["pending_id"], id.as_str());
    assert_eq!(bare["answers"]["what_changed"]["drift"], "unchanged");

    // Two names for one directory are not ambiguous.
    symlink("pending", base.join("pending-store")).unwrap();
    symlink("ws", base.join("workspace")).unwrap();
    assert_eq!(ok(&base, &[])["pending_id"], id.as_str());
    assert_eq!(ok(&fx.tmp, &["--dir", p(&base)])["status"], "pending");

    // Two different directories are, until the caller or the bundle file names one.
    fs::remove_file(base.join("pending-store")).unwrap();
    PendingStore::create(&base.join("pending-store")).unwrap();
    both_fail("pass --pending-store explicitly");
    let named = ok(
        &fx.tmp,
        &["--dir", p(&base), "--pending-store", p(&fx.pending)],
    );
    assert_eq!(named["pending_id"], id.as_str());
    let bundle = base.join("review-bundle.json");
    fs::write(&bundle, r#"{"pending_store": "pending"}"#).unwrap();
    assert_eq!(ok(&base, &[])["pending_id"], id.as_str());
    fs::remove_file(&bundle).unwrap();
    fs::remove_dir_all(base.join("pending-store")).unwrap();

    fs::remove_file(base.join("workspace")).unwrap();
    fs::create_dir(base.join("workspace")).unwrap();
    both_fail("pass --workspace explicitly");
    fs::remove_dir(base.join("workspace")).unwrap();

    // Links that leave the directory are refused for every name, including dangling ones.
    let outside = fx.root.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("file"), "{}").unwrap();
    for (name, target) in [
        ("pending-store", outside.clone()),
        ("workspace", outside.clone()),
        ("audit.jsonl", outside.join("file")),
        ("review-bundle.json", outside.join("file")),
        ("workspace", outside.join("absent")),
    ] {
        symlink(target, base.join(name)).unwrap();
        both_fail("resolves outside");
        fs::remove_file(base.join(name)).unwrap();
    }
    symlink(&outside, base.join("escape")).unwrap();
    fs::write(&bundle, r#"{"workspace": "escape"}"#).unwrap();
    both_fail("\"workspace\" is missing or outside");
}

#[test]
fn an_unavailable_ledger_is_never_described_as_no_append() {
    let fx = fixture();
    let g = gate(&fx, now());
    let (waiting, _) = hold(&g, "sess-one", "one");
    let (approved, hash) = hold(&g, "sess-one", "two");
    let (refused, _) = hold(&g, "sess-one", "three");
    let store = PendingStore::open(&fx.pending).unwrap();
    pending::approve(&store, &approved, &hash, &op(&fx)).unwrap();
    pending::refuse(&store, &refused, &op(&fx)).unwrap();
    let ledger = fx.sink.join(LEDGER_FILE);

    let check = || {
        for (id, status) in [
            (&waiting, "pending"),
            (&approved, "approved"),
            (&refused, "refused"),
        ] {
            let args = ["--pending-store", p(&fx.pending), "--id", id];
            let v = json_of(&fx, &args);
            assert_eq!(v["status"], status);
            assert_eq!(v["item"]["ledger_lines_for_effect"], Value::Null);
            let a = &v["answers"];
            assert_eq!(a["after_approval"]["completion_evidence"], false);
            assert_eq!(
                a["after_approval"]["outcome"],
                "UNKNOWN (ledger unavailable)"
            );
            let mut agree = vec![
                v["headline"].to_string(),
                a["after_approval"]["text"].to_string(),
                a["missing_evidence"].to_string(),
            ];
            if status != "refused" {
                agree.push(a["needs_review"]["text"].to_string());
                assert!(a["next_steps"].to_string().contains("pending refuse"));
            }
            for text in agree {
                let text = text.to_lowercase();
                assert!(text.contains("ledger") && text.contains("cannot be confirmed"));
            }
            assert!(a["next_steps"].to_string().contains("verify its ledger"));

            let legacy = |format: &str| {
                let out = Command::new(env!("CARGO_BIN_EXE_taintlock"))
                    .args(["pending", "review", "--pending-store", p(&fx.pending)])
                    .args(["--id", id, "--format", format])
                    .env("TMPDIR", &fx.tmp)
                    .output()
                    .unwrap();
                assert!(out.status.success());
                String::from_utf8(out.stdout).unwrap()
            };
            let handoff = [&args[..], &["--handoff"]].concat();
            for out in [
                v.to_string(),
                text(&fx, &args),
                text(&fx, &handoff),
                json_of(&fx, &handoff).to_string(),
                legacy("json"),
                legacy("text"),
            ] {
                for wrong in [
                    "no effect claim",
                    "receipt exists",
                    "No simulated append",
                    "nothing sent",
                    "never applied",
                    "Apply it or revoke it",
                    "was not applied",
                    "pending resume",
                    "pending approve",
                    "no matching local effect",
                ] {
                    assert!(!out.contains(wrong), "{status}: {wrong:?} in\n{out}");
                }
            }
        }
        let list = text(&fx, &["--pending-store", p(&fx.pending), "--list"]);
        assert_eq!(list.matches("CANNOT be confirmed").count(), 3);
    };
    fs::remove_file(&ledger).unwrap();
    check();
    fs::create_dir(&ledger).unwrap();
    check();
    fs::remove_dir(&ledger).unwrap();
    fs::write(&ledger, "not json\n").unwrap();
    check();
    fs::remove_dir_all(&fx.sink).unwrap();
    check();
}

/// Forms a leaked name could take in text or JSON.
fn encodings(name: &str) -> Vec<String> {
    let json = serde_json::to_string(name).unwrap();
    let hex = |sep: &str| {
        let bytes: Vec<String> = name.bytes().map(|b| format!("{sep}{b:02x}")).collect();
        bytes.concat()
    };
    let mut out = vec![
        name.to_lowercase(),
        json.trim_matches('"').to_lowercase(),
        name.escape_default().to_string().to_lowercase(),
        name.escape_unicode().to_string().to_lowercase(),
        name.replace(' ', "%20").to_lowercase(),
        name.replace('/', "\\/").to_lowercase(),
        hex(""),
        hex("%"),
    ];
    out.extend(name.split(['/', '.', ' ']).map(str::to_lowercase));
    out.retain(|form| form.len() > 4);
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handoff_replaces_every_private_name_and_adds_safe_guidance() {
    let fx = fixture();
    let gate = gate(&fx, now());
    let files = [
        "zephyrine-merger/acquisition plan.docx",
        "zephyrine-merger/caf\u{e9}-payroll.csv",
        "quillon_roadmap.md",
    ];
    fs::create_dir(fx.ws.join("zephyrine-merger")).unwrap();
    for file in files {
        fs::write(fx.ws.join(file), "fictional\n").unwrap();
    }
    let id = session(&fx, Arc::new(gate), "fictional status")
        .await
        .unwrap();
    let sources = [
        ("mcp_untrusted_read", "acmecorp_crm.fetch_salaries"),
        ("taint_marked_untrusted", "GET https://wiki.velmont.test/hr"),
        ("taint_marked_sensitive", "ledgerly-export"),
    ];
    let logger = Mutex::new(AuditLogger::open(&fx.audit).unwrap());
    for (kind, source) in sources {
        log(&logger, SESSION, kind, json!({ "source": source }));
    }
    for (surface, kind, details) in [
        (
            AuditSurface::Mcp,
            "mcp_sink_denied",
            json!({"server": "brindle_payouts", "tool": "wire_funds"}),
        ),
        // An MCP server may borrow the name of a known tool.
        (
            AuditSurface::Mcp,
            "taint_sink_denied",
            json!({"target": "gh", "method": "hidden_tool", "path": "issue comment"}),
        ),
        (
            AuditSurface::Http,
            "egress_denied",
            json!({"host": "vault.velmont.test", "method": "POST", "path": "/tenant/ninefold"}),
        ),
        (
            AuditSurface::Shell,
            "taint_sink_denied",
            json!({"target": "custom-deployer", "method": "ship-it", "path": "ship-it ninefold"}),
        ),
        (AuditSurface::Sandbox, "private_event_name", json!({})),
    ] {
        logger
            .lock()
            .unwrap()
            .append(AuditEvent {
                session_id: SESSION.into(),
                surface,
                event_type: kind.into(),
                owasp_tag: OwaspTag::None,
                decision: AuditDecision::Deny,
                details,
                timestamp: None,
            })
            .unwrap();
    }
    drop(logger);

    let root = fs::canonicalize(&fx.ws).unwrap();
    let project = format!("project-{}", &sha256_hex(p(&root).as_bytes())[..12]);
    let item = [
        "--pending-store",
        p(&fx.pending),
        "--audit",
        p(&fx.audit),
        "--handoff",
    ];
    let audit_only = ["--audit", p(&fx.audit), "--handoff"];
    let record_only = ["--pending-store", p(&fx.pending), "--handoff"];
    let mut private: Vec<&str> = files.to_vec();
    private.extend(sources.map(|(_, source)| source));
    private.extend([
        "docs/README.md",
        SOURCE,
        SESSION,
        "brindle_payouts",
        "wire_funds",
        "hidden_tool",
        "vault.velmont.test",
        "ninefold",
        "custom-deployer",
        "ship-it",
        "private_event_name",
        "fictional-person",
        FILE_BODY,
    ]);
    // The unmodified review does show these names, so the checks below are not vacuous.
    let full = json_of(&fx, &item[..4]).to_string();
    for name in files.iter().chain(&["acmecorp_crm", "brindle_payouts"]) {
        assert!(full.contains(name), "fixture lost {name:?}");
    }
    let clean = |out: &str| {
        let lower = out.to_lowercase();
        for form in private.iter().flat_map(|name| encodings(name)) {
            assert!(!lower.contains(&form), "handoff leaked {form:?}\n{out}");
        }
        for command in ["--", "taintlock pending", "taintlock review", "`", p(&root)] {
            assert!(!out.contains(command), "handoff has {command:?}\n{out}");
        }
    };
    for (args, expected) in [
        (&item[..], project.as_str()),
        (&record_only[..], project.as_str()),
        (&audit_only[..], "project-unknown"),
    ] {
        let v = json_of(&fx, args);
        clean(&v.to_string());
        assert_eq!(v["project_ref"], expected);
        let step = v["next_step"].as_str().unwrap();
        assert!(step.contains("operator"));
        let screen = text(&fx, args);
        clean(&screen);
        assert!(screen.contains(&format!("PROJECT  {expected}\n")));
        assert!(screen.contains(&format!("Next step\n   {step}\n")));
    }

    let v = json_of(&fx, &item);
    assert_eq!(
        v["what_changed"]["edited_paths"].as_array().unwrap().len(),
        4
    );
    let decisions = v["sessions"][0]["decisions"].as_array().unwrap();
    let shown: Vec<(&str, &str)> = decisions
        .iter()
        .map(|d| {
            (
                d["target"].as_str().unwrap(),
                d["operation"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(shown[0], ("gh", "GitHub issue operation"));
    assert!(shown[1].0.starts_with("mcp:server-") && shown[1].1.starts_with("tool-"));
    assert!(shown[2].0.starts_with("mcp:server-") && shown[2].1.starts_with("tool-"));
    assert!(shown[3].0.starts_with("http:host-") && shown[3].1 == "POST");
    assert!(shown[4].0.starts_with("target-") && shown[4].1 == "[operation omitted]");
    assert_eq!(decisions[5]["event_type"], "other_event");

    // The guidance follows the state and never becomes a command.
    let mut steps = vec![v["next_step"].clone()];
    let mut step = |expected: &str| {
        let v = json_of(&fx, &record_only);
        clean(&v.to_string());
        clean(&text(&fx, &record_only));
        assert_eq!(v["status"], expected);
        assert!(!steps.contains(&v["next_step"]), "{expected}");
        steps.push(v["next_step"].clone());
    };
    let store = PendingStore::open(&fx.pending).unwrap();
    let hash = v["still_needs_review"]["proposal_sha256"].as_str().unwrap();
    pending::approve(&store, &id, hash, &op(&fx)).unwrap();
    step("approved");
    pending::resume(&store, &id, &op(&fx)).unwrap();
    step("applied");
    let proposal = fx.pending.join("records").join(&id).join("proposal.json");
    fs::write(proposal, "{}").unwrap();
    step("unknown");
}

const TRUSTED_HOST: &str = "llm.example.test";
const ISSUE: &str = "workspace:issue-42.md";

/// The records of one read that was classified but did not come through the MCP proxy.
fn observe(audit: &Mutex<AuditLogger>, source: &str, class: &str) {
    let details = json!({
        "source_identity": source, "classification": class, "raised_state": class == "untrusted",
    });
    log(audit, SESSION, "source_read_observed", details);
}

/// A held action after `trusted` trusted reads and then one read of each untrusted source.
/// Three more trusted reads follow the hold.
async fn busy_session(fx: &Fixture, trusted: usize, untrusted: &[&str]) -> String {
    let cfg =
        Config::from_yaml_str(&Config::starter_yaml(taintlock::config::AuthMode::ApiKey)).unwrap();
    let audit = Arc::new(Mutex::new(AuditLogger::open(&fx.audit).unwrap()));
    let handle = IpcServer::start(
        fx.root.path().join("s.sock"),
        Arc::new(TaintEngine::new(&cfg).unwrap()),
        Arc::new(gate(fx, now())),
        Some(Arc::clone(&audit)),
        SESSION,
    )
    .await
    .unwrap();
    let client = IpcClient::new(handle.socket_path(), handle.client_token());
    for _ in 0..trusted {
        observe(&audit, TRUSTED_HOST, "trusted");
    }
    for &source in untrusted {
        observe(&audit, source, "untrusted");
        client
            .mark_untrusted(AuditSurface::Supervisor, source)
            .await
            .unwrap();
    }
    let argv = argv("fictional status");
    let resp = client
        .check_shell_sink(action(&argv), argv.clone())
        .await
        .unwrap();
    handle.shutdown().await;
    for _ in 0..3 {
        observe(&audit, TRUSTED_HOST, "trusted");
    }
    resp.pending_id.unwrap()
}

/// The source rows and the trusted count of a text screen, in printed order.
fn source_lines(screen: &str) -> Vec<&str> {
    screen
        .lines()
        .filter(|l| l.starts_with("   Observed  ") || l.starts_with("   Trusted   "))
        .collect()
}

fn names(sources: &Value) -> Vec<&str> {
    let sources = sources.as_array().unwrap().iter();
    sources.map(|s| s["source"].as_str().unwrap()).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_untrusted_read_is_never_hidden_behind_trusted_reads() {
    let fx = fixture();
    let id = busy_session(&fx, 37, &[ISSUE]).await;
    let store = ["--pending-store", p(&fx.pending)];
    let audit = ["--audit", p(&fx.audit)];
    let both = [&store[..], &audit[..]].concat();
    let with = |extra: &'static str| [&both[..], &[extra]].concat();

    // Item screen: the untrusted source first, the trusted reads before the hold as a count.
    let screen = text(&fx, &both);
    let lines = source_lines(&screen);
    assert_eq!(lines.len(), 2, "{screen}");
    assert!(lines[0].contains(&format!(
        "taint_marked_untrusted: {ISSUE} -> UNTRUSTED_READ (audit #38"
    )));
    assert_eq!(
        lines[1],
        "   Trusted   37 trusted read(s) observed (listed in the JSON output)"
    );
    assert!(!screen.contains("more in the JSON output"));
    assert!(!screen.contains(TRUSTED_HOST));

    // JSON: the full list keeps its recorded order, and the untrusted entries stand alone.
    let item = json_of(&fx, &both);
    let provenance = &item["provenance"];
    let all = provenance["observed_sources"].as_array().unwrap();
    assert_eq!(all.len(), 39);
    assert!(all
        .windows(2)
        .all(|w| w[0]["audit_seq"].as_u64() < w[1]["audit_seq"].as_u64()));
    assert_eq!(provenance["trusted_read_count"], 37);
    assert_eq!(names(&provenance["untrusted_sources"]), [ISSUE, ISSUE]);
    assert_eq!(provenance["untrusted_sources"], json!(all[37..]));
    let session = &item["audit"]["sessions"][0];
    assert_eq!(session["trusted_read_count"], 40);
    assert_eq!(names(&session["untrusted_sources"]), [ISSUE, ISSUE]);

    // List: the row and the session both name the source next to the count.
    let list = json_of(&fx, &with("--list"));
    let row = &list["items"][0];
    assert_eq!(row["pending_id"], id.as_str());
    assert_eq!(row["untrusted_sources"], provenance["untrusted_sources"]);
    assert_eq!(row["trusted_read_count"], 37);
    let screen = text(&fx, &with("--list"));
    for n in [37, 40] {
        let line = format!("    untrusted: {ISSUE} | {n} trusted read(s)");
        assert!(screen.lines().any(|l| l == line), "{line}\n{screen}");
    }

    // Handoff: the same order and count, with the name replaced by its alias.
    let alias = format!("source-{}", &sha256_hex(ISSUE.as_bytes())[..8]);
    let handoff = json_of(&fx, &with("--handoff"));
    for part in [&handoff["still_needs_review"], &handoff["sessions"][0]] {
        assert_eq!(names(&part["untrusted_sources"]), [&alias, &alias]);
    }
    assert_eq!(handoff["still_needs_review"]["trusted_read_count"], 37);
    let screen = text(&fx, &with("--handoff"));
    let lines = source_lines(&screen);
    assert_eq!(lines.len(), 2, "{screen}");
    assert!(lines[0].contains(&format!("{alias} -> UNTRUSTED_READ")));
    assert!(lines[1].contains("37 trusted read(s)"));
    assert!(!screen.contains(ISSUE) && !handoff.to_string().contains(ISSUE));

    // A snapshot written before the count existed renders the same way.
    let dir = fx.root.path().join("snapshot");
    fs::create_dir(&dir).unwrap();
    let mut old = handoff.clone();
    for key in ["untrusted_sources", "trusted_read_count"] {
        let needs = old["still_needs_review"].as_object_mut().unwrap();
        needs.remove(key).unwrap();
    }
    fs::write(dir.join("handoff.json"), old.to_string()).unwrap();
    let bundle = json!({"mode": "redacted_snapshot", "handoff": "handoff.json"});
    fs::write(dir.join("review-bundle.json"), bundle.to_string()).unwrap();
    assert_eq!(source_lines(&text(&fx, &["--dir", p(&dir)])), lines);

    // Session screen, from the audit alone.
    let screen = text(&fx, &audit);
    let lines = source_lines(&screen);
    assert_eq!(lines.len(), 2, "{screen}");
    assert!(lines[0].contains(ISSUE));
    assert!(lines[1].contains("40 trusted read(s)"));

    // The pending record alone names the source and does not claim a trusted count.
    let bare = json_of(&fx, &store);
    assert_eq!(names(&bare["provenance"]["untrusted_sources"]), [ISSUE]);
    assert_eq!(bare["provenance"]["trusted_read_count"], Value::Null);
    let screen = text(&fx, &store);
    let lines = source_lines(&screen);
    assert_eq!(lines.len(), 1, "{screen}");
    assert!(lines[0].contains(ISSUE));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_untrusted_source_is_shown_and_repeats_share_a_row() {
    let fx = fixture();
    // More distinct sources than a truncated list would print, then the first one again.
    let many: Vec<String> = (0..14).map(|n| format!("workspace:note-{n}.md")).collect();
    let mut reads: Vec<&str> = many.iter().map(String::as_str).collect();
    reads.extend([reads[0], reads[0]]);
    // Enough trusted reads to exceed the bound on the listed ones.
    busy_session(&fx, 300, &reads).await;
    let args = ["--pending-store", p(&fx.pending), "--audit", p(&fx.audit)];

    let screen = text(&fx, &args);
    let lines = source_lines(&screen);
    assert_eq!(lines.len(), 15, "{screen}");
    for (line, source) in lines.iter().zip(&many) {
        assert!(line.contains(&format!(": {source} -> UNTRUSTED_READ")));
    }
    assert!(lines[0].ends_with("; repeated 2 time(s), last at audit #331)"));
    assert!(!lines[1].contains("repeated"));
    // Three later trusted reads displaced three of the 256 kept before the hold.
    assert_eq!(
        lines[14],
        "   Trusted   300 trusted read(s) observed (253 of them listed in the JSON output)"
    );

    let v = json_of(&fx, &args);
    let provenance = &v["provenance"];
    assert_eq!(provenance["trusted_read_count"], 300);
    // An observation and a mark for each of the 16 reads; none of them is dropped.
    assert_eq!(names(&provenance["untrusted_sources"]).len(), 32);
    let session = &v["audit"]["sessions"][0];
    assert_eq!(session["trusted_read_count"], 303);
    assert_eq!(session["observed_sources_total"], 335);
    assert_eq!(names(&session["observed_sources"]).len(), 256 + 32);

    let list = text(&fx, &[&args[..], &["--list"]].concat());
    assert!(list.contains(
        "    untrusted: workspace:note-0.md, workspace:note-1.md, workspace:note-2.md and 11 more untrusted source(s) | 300 trusted read(s)"
    ), "{list}");
}

#[test]
fn many_untrusted_marks_do_not_displace_the_first_one() {
    let fx = fixture();
    let logger = Mutex::new(AuditLogger::open(&fx.audit).unwrap());
    let mark = |source: &str| {
        let details = json!({ "source": source });
        log(&logger, SESSION, "taint_marked_untrusted", details);
    };
    mark(ISSUE);
    for _ in 0..300 {
        mark("workspace:other.md");
    }
    observe(&logger, "unlabelled", "unexpected");
    drop(logger);
    let args = ["--audit", p(&fx.audit)];
    let session = &json_of(&fx, &args)["audit"]["sessions"][0];
    assert_eq!(names(&session["untrusted_sources"]).len(), 301);
    assert_eq!(session["untrusted_sources"][0]["source"], ISSUE);
    let screen = text(&fx, &args);
    let lines = source_lines(&screen);
    assert_eq!(lines.len(), 3, "{screen}");
    assert!(lines[0].contains(ISSUE));
    assert!(lines[1].contains("repeated 299 time(s), last at audit #300"));
    assert!(lines[2].contains("UNCLASSIFIED_OBSERVED"));
}

#[test]
fn trusted_only_sessions_list_reads_and_name_no_untrusted_source() {
    let fx = fixture();
    let logger = Mutex::new(AuditLogger::open(&fx.audit).unwrap());
    for _ in 0..10 {
        observe(&logger, TRUSTED_HOST, "trusted");
    }
    let args = ["--audit", p(&fx.audit)];
    let clean = "No untrusted or sensitive read was recorded.";
    let screen = text(&fx, &args);
    let lines = source_lines(&screen);
    assert_eq!(lines.len(), 10, "{screen}");
    assert!(lines
        .iter()
        .all(|l| l.contains("llm.example.test -> TRUSTED_OBSERVED")));
    assert!(screen.contains(clean));

    observe(&logger, TRUSTED_HOST, "trusted");
    drop(logger);
    let screen = text(&fx, &args);
    let lines = source_lines(&screen);
    assert_eq!(lines.len(), 11, "{screen}");
    assert_eq!(
        lines[10],
        "   Trusted   11 trusted read(s) observed (listed in the JSON output)"
    );
    assert!(screen.contains(clean));
    let list = text(&fx, &[&args[..], &["--list"]].concat());
    assert!(list.lines().any(|l| l == "    11 trusted read(s)"));
    let session = &json_of(&fx, &args)["audit"]["sessions"][0];
    assert_eq!(session["untrusted_sources"], json!([]));
    assert_eq!(session["trusted_read_count"], 11);
}

#[test]
fn a_later_sensitive_read_does_not_replace_the_untrusted_source() {
    let fx = fixture();
    let source = |label: &str, source: &str| TaintEventRecord {
        label: label.into(),
        surface: AuditSurface::Http,
        source: source.into(),
        timestamp: "2026-01-01T00:00:00.000000000Z".into(),
    };
    let held = |body: &str, sources: Vec<TaintEventRecord>| {
        let argv = argv(body);
        let action = action(&argv);
        let snapshot = TaintSnapshot {
            clean: false,
            untrusted_read: true,
            sensitive_read: true,
            sources,
        };
        let hash = action.action_sha256();
        let gate = gate(&fx, now());
        let receipt = gate
            .create_held(SESSION, &action, &hash, Some(&argv), &snapshot)
            .unwrap();
        gate.commit(&receipt.pending_id).unwrap();
        receipt.pending_id
    };
    let api = "POST https://api.example.test/v1";
    let id = held(
        "one",
        vec![
            source("UNTRUSTED_READ", ISSUE),
            source("SENSITIVE_READ", api),
        ],
    );
    let base = ["--pending-store", p(&fx.pending), "--id"];
    let screen = text(&fx, &[&base[..], &[&id]].concat());
    let lines = source_lines(&screen);
    assert_eq!(lines.len(), 2, "{screen}");
    assert!(lines[0].contains(&format!("{ISSUE} -> UNTRUSTED_READ (")));
    assert!(lines[1].contains(&format!("{api} -> SENSITIVE_READ (")));
    let show = Command::new(env!("CARGO_BIN_EXE_taintlock"))
        .args(["pending", "show", &id, "--pending-dir", p(&fx.pending)])
        .env("TMPDIR", &fx.tmp)
        .output()
        .unwrap();
    let show = String::from_utf8(show.stdout).unwrap();
    assert!(
        show.contains(&format!(
            "(last untrusted source: {ISSUE}; last source: {api})"
        )),
        "{show}"
    );

    // Order reversed: sensitive A followed by untrusted B keeps both identities separate.
    let id = held(
        "sensitive-then-untrusted",
        vec![
            source("SENSITIVE_READ", api),
            source("UNTRUSTED_READ", ISSUE),
        ],
    );
    let screen = text(&fx, &[&base[..], &[&id]].concat());
    let lines = source_lines(&screen);
    assert_eq!(lines.len(), 2, "{screen}");
    assert!(lines[0].contains(&format!("{ISSUE} -> UNTRUSTED_READ (")));
    assert!(lines[1].contains(&format!("{api} -> SENSITIVE_READ (")));
    assert!(!lines[1].contains(ISSUE), "{screen}");
    let json = json_of(&fx, &[&base[..], &[&id]].concat());
    assert_eq!(json["provenance"]["observed_sources"][0]["source"], ISSUE);
    assert_eq!(
        json["provenance"]["observed_sources"][0]["label"],
        "UNTRUSTED_READ"
    );
    assert_eq!(json["provenance"]["observed_sources"][1]["source"], api);
    assert_eq!(
        json["provenance"]["observed_sources"][1]["label"],
        "SENSITIVE_READ"
    );
    let handoff = json_of(&fx, &[&base[..], &[&id], &["--handoff"]].concat());
    let h_sources = handoff["still_needs_review"]["observed_sources"]
        .as_array()
        .unwrap();
    assert_eq!(h_sources.len(), 2);
    assert_ne!(h_sources[0]["source"], h_sources[1]["source"]);
    assert_eq!(h_sources[0]["label"], "UNTRUSTED_READ");
    assert_eq!(h_sources[1]["label"], "SENSITIVE_READ");

    // A single source that raises both UNTRUSTED_READ and SENSITIVE_READ preserves both labels.
    let shared = "GET https://api.example.test/secret-feed";
    let id = held(
        "same-source",
        vec![
            source("UNTRUSTED_READ", shared),
            source("SENSITIVE_READ", shared),
        ],
    );
    let screen = text(&fx, &[&base[..], &[&id]].concat());
    let lines = source_lines(&screen);
    assert_eq!(lines.len(), 2, "{screen}");
    assert!(lines[0].contains(&format!("{shared} -> UNTRUSTED_READ (")));
    assert!(lines[1].contains(&format!("{shared} -> SENSITIVE_READ (")));
    let json = json_of(&fx, &[&base[..], &[&id]].concat());
    assert_eq!(
        json["provenance"]["untrusted_sources"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        json["provenance"]["observed_sources"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        json["provenance"]["observed_sources"][1]["label"],
        "SENSITIVE_READ"
    );
    let handoff = json_of(&fx, &[&base[..], &[&id], &["--handoff"]].concat());
    assert_eq!(
        handoff["still_needs_review"]["observed_sources"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        handoff["still_needs_review"]["observed_sources"][1]["label"],
        "SENSITIVE_READ"
    );

    // A hold with no recorded source says so instead of implying one.
    let id = held("two", vec![]);
    for extra in [&[][..], &["--handoff"]] {
        let screen = text(&fx, &[&base[..], &[&id], extra].concat());
        assert!(screen.contains("This evidence does not name the untrusted source."));
    }
}

#[test]
fn large_redacted_handoff_compacts_to_fit_and_reopens_cleanly() {
    let fx = fixture();
    // Write 3,100 valid hash-chained marks directly so the test stays O(N) instead of O(N^2).
    let mut prev_hash = GENESIS_PREV_HASH.to_string();
    let mut lines_buf = String::with_capacity(3100 * 320);
    for seq in 0..3100u64 {
        let name = format!("workspace:issue-{:02}.md", (seq % 14) + 1);
        let mut record = AuditRecord {
            seq,
            timestamp: "2026-01-01T00:00:00.000000000Z".to_string(),
            session_id: SESSION.to_string(),
            surface: AuditSurface::Shell,
            event_type: "taint_marked_untrusted".to_string(),
            owasp_tag: OwaspTag::Asi01,
            decision: AuditDecision::Info,
            details: json!({ "source": name }),
            prev_hash: prev_hash.clone(),
            entry_hash: String::new(),
        };
        record.entry_hash = compute_record_hash(&record).unwrap();
        prev_hash = record.entry_hash.clone();
        lines_buf.push_str(&serde_json::to_string(&record).unwrap());
        lines_buf.push('\n');
    }
    fs::write(&fx.audit, lines_buf).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_taintlock"))
        .args(["review", "--audit", p(&fx.audit), "--handoff", "--json"])
        .env("TMPDIR", &fx.tmp)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stdout.len() <= 1024 * 1024,
        "handoff exceeded 1 MiB: {} bytes",
        out.stdout.len()
    );

    let snap_dir = fx.tmp.join("large-snapshot");
    fs::create_dir_all(&snap_dir).unwrap();
    fs::write(snap_dir.join("handoff.json"), &out.stdout).unwrap();
    fs::write(
        snap_dir.join("review-bundle.json"),
        json!({ "mode": "redacted_snapshot", "handoff": "handoff.json" }).to_string(),
    )
    .unwrap();

    let reopened = text(&fx, &["--dir", p(&snap_dir)]);
    let lines = source_lines(&reopened);
    assert_eq!(lines.len(), 14, "{reopened}");
    assert!(
        lines
            .iter()
            .all(|l| l.contains("-> UNTRUSTED_READ (") && l.contains("repeated ")),
        "{reopened}"
    );

    // An externally supplied handoff over 1 MiB returns an explicit size diagnostic.
    let huge_dir = fx.tmp.join("huge-snapshot");
    fs::create_dir_all(&huge_dir).unwrap();
    fs::write(huge_dir.join("handoff.json"), vec![b' '; 1024 * 1024 + 64]).unwrap();
    fs::write(
        huge_dir.join("review-bundle.json"),
        json!({ "mode": "redacted_snapshot", "handoff": "handoff.json" }).to_string(),
    )
    .unwrap();
    let err = Command::new(env!("CARGO_BIN_EXE_taintlock"))
        .args(["review", "--dir", p(&huge_dir)])
        .env("TMPDIR", &fx.tmp)
        .output()
        .unwrap();
    assert!(!err.status.success());
    let stderr = String::from_utf8_lossy(&err.stderr);
    assert!(
        stderr.contains("too large") && stderr.contains("1048576"),
        "{stderr}"
    );
}

#[test]
fn capped_handoff_retains_distinct_untrusted_source_and_discloses_decision_link_omissions() {
    let fx = fixture();
    // 5,200 distinct sensitive marks followed by 1 untrusted mark at seq 5200.
    let mut prev_hash = GENESIS_PREV_HASH.to_string();
    let mut lines_buf = String::with_capacity(5201 * 320);
    for seq in 0..5201u64 {
        let (event_type, name) = if seq < 5200 {
            (
                "taint_marked_sensitive",
                format!("workspace:secret-{seq:04}.txt"),
            )
        } else {
            ("taint_marked_untrusted", ISSUE.to_string())
        };
        let mut record = AuditRecord {
            seq,
            timestamp: "2026-01-01T00:00:00.000000000Z".to_string(),
            session_id: SESSION.to_string(),
            surface: AuditSurface::Shell,
            event_type: event_type.to_string(),
            owasp_tag: OwaspTag::Asi01,
            decision: AuditDecision::Info,
            details: json!({ "source": name }),
            prev_hash: prev_hash.clone(),
            entry_hash: String::new(),
        };
        record.entry_hash = compute_record_hash(&record).unwrap();
        prev_hash = record.entry_hash.clone();
        lines_buf.push_str(&serde_json::to_string(&record).unwrap());
        lines_buf.push('\n');
    }
    fs::write(&fx.audit, lines_buf).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_taintlock"))
        .args(["review", "--audit", p(&fx.audit), "--handoff", "--json"])
        .env("TMPDIR", &fx.tmp)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.len() <= 1024 * 1024);

    let snap_dir = fx.tmp.join("mixed-cap-snapshot");
    fs::create_dir_all(&snap_dir).unwrap();
    fs::write(snap_dir.join("handoff.json"), &out.stdout).unwrap();
    fs::write(
        snap_dir.join("review-bundle.json"),
        json!({ "mode": "redacted_snapshot", "handoff": "handoff.json" }).to_string(),
    )
    .unwrap();

    let reopened_json = json_of(&fx, &["--dir", p(&snap_dir)]);
    let session = &reopened_json["snapshot"]["sessions"][0];
    let untrusted = session["untrusted_sources"].as_array().unwrap();
    assert_eq!(untrusted.len(), 1);
    assert_eq!(untrusted[0]["audit_seq"], 5200);
    let observed = session["observed_sources"].as_array().unwrap();
    assert_eq!(observed.len(), 512);
    assert!(observed
        .windows(2)
        .all(|w| w[0]["audit_seq"].as_u64() < w[1]["audit_seq"].as_u64()));
    assert_eq!(observed.last().unwrap()["audit_seq"], 5200);
    let missing = reopened_json["snapshot"]["missing_evidence"].to_string();
    assert!(
        missing.contains("omitted 4689 additional source"),
        "{missing}"
    );

    let reopened_text = text(&fx, &["--dir", p(&snap_dir)]);
    let lines = source_lines(&reopened_text);
    assert!(
        lines[0].contains("-> UNTRUSTED_READ (audit #5200"),
        "{}",
        lines[0]
    );

    // 3,100 untrusted marks across 14 names followed by 22 holds omit decision source links
    // and explicitly disclose the omission in missing_evidence.
    let fx2 = fixture();
    let mut prev_hash = GENESIS_PREV_HASH.to_string();
    let mut buf2 = String::with_capacity(3122 * 320);
    for seq in 0..3100u64 {
        let mut record = AuditRecord {
            seq,
            timestamp: "2026-01-01T00:00:00.000000000Z".to_string(),
            session_id: SESSION.to_string(),
            surface: AuditSurface::Shell,
            event_type: "taint_marked_untrusted".to_string(),
            owasp_tag: OwaspTag::Asi01,
            decision: AuditDecision::Info,
            details: json!({ "source": format!("workspace:issue-{:02}.md", (seq % 14) + 1) }),
            prev_hash: prev_hash.clone(),
            entry_hash: String::new(),
        };
        record.entry_hash = compute_record_hash(&record).unwrap();
        prev_hash = record.entry_hash.clone();
        buf2.push_str(&serde_json::to_string(&record).unwrap());
        buf2.push('\n');
    }
    for i in 0..22u64 {
        let seq = 3100 + i;
        let mut record = AuditRecord {
            seq,
            timestamp: "2026-01-01T00:00:01.000000000Z".to_string(),
            session_id: SESSION.to_string(),
            surface: AuditSurface::Shell,
            event_type: "taint_sink_denied".to_string(),
            owasp_tag: OwaspTag::Asi01,
            decision: AuditDecision::Deny,
            details: json!({
                "target": "git",
                "method": "push",
                "path": "push origin main",
                "reason": "untrusted",
            }),
            prev_hash: prev_hash.clone(),
            entry_hash: String::new(),
        };
        record.entry_hash = compute_record_hash(&record).unwrap();
        prev_hash = record.entry_hash.clone();
        buf2.push_str(&serde_json::to_string(&record).unwrap());
        buf2.push('\n');
    }
    fs::write(&fx2.audit, buf2).unwrap();

    let h2 = json_of(&fx2, &["--audit", p(&fx2.audit), "--handoff"]);
    let decisions = h2["sessions"][0]["decisions"].as_array().unwrap();
    assert_eq!(decisions.len(), 22);
    assert!(decisions
        .iter()
        .all(|d| d["observed_source_seqs"].as_array().unwrap().is_empty()));
    let missing2 = h2["missing_evidence"].to_string();
    assert!(
        missing2.contains("observed_source_seqs") && missing2.contains("22 decision(s)"),
        "{missing2}"
    );
}

#[test]
fn imported_v1_repeats_and_near_limit_reexport_are_safe() {
    let fx = fixture();
    let (id, _) = hold(&gate(&fx, now()), "sess-one", "one");
    let mut base = json_of(&fx, &["--pending-store", p(&fx.pending), "--handoff"]);
    let dir = fx.tmp.join("v1-repeats");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("review-bundle.json"),
        json!({ "mode": "redacted_snapshot", "handoff": "handoff.json" }).to_string(),
    )
    .unwrap();

    // Two folded rows of the same key covering #0-2 and #3-6 report 6 repeats ending at #6.
    base["still_needs_review"]["observed_sources"] = json!([
        {
            "surface": "shell",
            "source": "source-11111111",
            "event_type": "taint_marked_untrusted",
            "timestamp": "2026-01-01T00:00:00Z",
            "audit_seq": 0,
            "label": "UNTRUSTED_READ",
            "repeat_count": 2,
            "last_audit_seq": 2
        },
        {
            "surface": "shell",
            "source": "source-11111111",
            "event_type": "taint_marked_untrusted",
            "timestamp": "2026-01-01T00:00:03Z",
            "audit_seq": 3,
            "label": "UNTRUSTED_READ",
            "repeat_count": 3,
            "last_audit_seq": 6
        }
    ]);
    fs::write(dir.join("handoff.json"), base.to_string()).unwrap();
    let screen = text(&fx, &["--dir", p(&dir)]);
    assert!(
        screen.contains("; repeated 6 time(s), last at audit #6)"),
        "{screen}"
    );

    // Overflowing repeat_count never panics.
    base["still_needs_review"]["observed_sources"][0]["repeat_count"] = json!(u64::MAX);
    fs::write(dir.join("handoff.json"), base.to_string()).unwrap();
    let screen = text(&fx, &["--dir", p(&dir)]);
    assert!(
        screen.contains(&format!(
            "; repeated {} time(s), last at audit #6)",
            u64::MAX
        )),
        "{screen}"
    );

    // A near-limit compact v1 snapshot (~1,048,550 bytes) opens, re-exports within 1 MiB,
    // and the re-exported payload reopens cleanly.
    let mut near = json_of(&fx, &["--pending-store", p(&fx.pending), "--handoff"]);
    let base_len = serde_json::to_string(&near).unwrap().len();
    let pad_len = (1024usize * 1024 - 26).saturating_sub(base_len);
    near["omitted"] = json!(format!(
        "{}{}",
        near["omitted"].as_str().unwrap(),
        "x".repeat(pad_len)
    ));
    let compact_bytes = serde_json::to_string(&near).unwrap();
    assert!(compact_bytes.len() <= 1024 * 1024);
    assert!(compact_bytes.len() >= 1024 * 1024 - 128);
    let near_dir = fx.tmp.join("near-limit-v1");
    fs::create_dir_all(&near_dir).unwrap();
    fs::write(near_dir.join("handoff.json"), &compact_bytes).unwrap();
    fs::write(
        near_dir.join("review-bundle.json"),
        json!({ "mode": "redacted_snapshot", "handoff": "handoff.json" }).to_string(),
    )
    .unwrap();

    // Opening in text mode still shows the SNAPSHOT reader note.
    let screen = text(&fx, &["--dir", p(&near_dir)]);
    assert!(screen.contains("SNAPSHOT Read-only redacted snapshot."));

    // Re-exporting stays <= 1 MiB without losing sources, and reopens cleanly.
    let out = Command::new(env!("CARGO_BIN_EXE_taintlock"))
        .args(["review", "--dir", p(&near_dir), "--handoff", "--json"])
        .env("TMPDIR", &fx.tmp)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stdout.len() <= 1024 * 1024,
        "re-exported snapshot exceeded 1 MiB: {} bytes",
        out.stdout.len()
    );
    let reexported: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(reexported.get("snapshot_note").is_none());
    assert_eq!(reexported["pending_id"], id.as_str());
    assert_eq!(
        reexported["still_needs_review"]["observed_sources"],
        near["still_needs_review"]["observed_sources"]
    );
    assert_eq!(
        reexported["still_needs_review"]["untrusted_sources"],
        near["still_needs_review"]["untrusted_sources"]
    );

    let reopen_dir = fx.tmp.join("near-limit-reopened");
    fs::create_dir_all(&reopen_dir).unwrap();
    fs::write(reopen_dir.join("handoff.json"), &out.stdout).unwrap();
    fs::write(
        reopen_dir.join("review-bundle.json"),
        json!({ "mode": "redacted_snapshot", "handoff": "handoff.json" }).to_string(),
    )
    .unwrap();
    let reopened = json_of(&fx, &["--dir", p(&reopen_dir)]);
    assert_eq!(reopened["pending_id"], id.as_str());
    assert_eq!(
        reopened["snapshot"]["still_needs_review"]["observed_sources"],
        near["still_needs_review"]["observed_sources"]
    );
}

#[test]
fn reexport_preserves_2000_sources_and_legacy_v1_snapshots_and_trusted_counts() {
    let fx = fixture();
    // 2,000 distinct untrusted marks produce a fresh handoff just under 1 MiB pretty (~688 KiB compact).
    let mut prev_hash = GENESIS_PREV_HASH.to_string();
    let mut lines_buf = String::with_capacity(2000 * 320);
    for seq in 0..2000u64 {
        let name = if seq < 10 {
            format!("GET https://docs.example.test/page-{seq}")
        } else {
            format!("workspace:file-{seq:04}.md")
        };
        let mut record = AuditRecord {
            seq,
            timestamp: "2026-01-01T00:00:00.000000000Z".to_string(),
            session_id: SESSION.to_string(),
            surface: AuditSurface::Shell,
            event_type: "taint_marked_untrusted".to_string(),
            owasp_tag: OwaspTag::Asi01,
            decision: AuditDecision::Info,
            details: json!({ "source": name }),
            prev_hash: prev_hash.clone(),
            entry_hash: String::new(),
        };
        record.entry_hash = compute_record_hash(&record).unwrap();
        prev_hash = record.entry_hash.clone();
        lines_buf.push_str(&serde_json::to_string(&record).unwrap());
        lines_buf.push('\n');
    }
    fs::write(&fx.audit, lines_buf).unwrap();

    let fresh_out = Command::new(env!("CARGO_BIN_EXE_taintlock"))
        .args(["review", "--audit", p(&fx.audit), "--handoff", "--json"])
        .env("TMPDIR", &fx.tmp)
        .output()
        .unwrap();
    assert!(fresh_out.status.success());
    assert!(fresh_out.stdout.len() <= 1024 * 1024);
    let fresh_json: Value = serde_json::from_slice(&fresh_out.stdout).unwrap();
    assert_eq!(
        fresh_json["sessions"][0]["observed_sources"]
            .as_array()
            .unwrap()
            .len(),
        2000
    );

    let snap_dir = fx.tmp.join("snap-2000");
    fs::create_dir_all(&snap_dir).unwrap();
    fs::write(snap_dir.join("handoff.json"), &fresh_out.stdout).unwrap();
    fs::write(
        snap_dir.join("review-bundle.json"),
        json!({ "mode": "redacted_snapshot", "handoff": "handoff.json" }).to_string(),
    )
    .unwrap();

    // Both `--handoff` text and `--handoff --json` preserve all 2,000 sources without truncation.
    let reexport_text = text(&fx, &["--dir", p(&snap_dir), "--handoff"]);
    assert_eq!(source_lines(&reexport_text).len(), 2000);
    assert!(!reexport_text.contains("omitted"));

    let reexport_out = Command::new(env!("CARGO_BIN_EXE_taintlock"))
        .args(["review", "--dir", p(&snap_dir), "--handoff", "--json"])
        .env("TMPDIR", &fx.tmp)
        .output()
        .unwrap();
    assert!(reexport_out.status.success());
    assert!(reexport_out.stdout.len() <= 1024 * 1024);
    let reexport_json: Value = serde_json::from_slice(&reexport_out.stdout).unwrap();
    assert_eq!(
        reexport_json["sessions"][0]["observed_sources"],
        fresh_json["sessions"][0]["observed_sources"]
    );
    assert_eq!(
        reexport_json["sessions"][0]["untrusted_sources"],
        fresh_json["sessions"][0]["untrusted_sources"]
    );
    assert_eq!(
        reexport_json["missing_evidence"],
        fresh_json["missing_evidence"]
    );

    // Full legacy v1 snapshot (no untrusted_sources or trusted_read_count anywhere) with 55
    // trusted reads + 1 untrusted mark at exact 1,048,576 bytes re-exports cleanly and keeps
    // exact legacy shape and 55 trusted reads.
    let (id, _) = hold(&gate(&fx, now()), "sess-one", "one");
    let mut legacy = json_of(&fx, &["--pending-store", p(&fx.pending), "--handoff"]);
    let needs = legacy["still_needs_review"].as_object_mut().unwrap();
    needs.remove("untrusted_sources");
    needs.remove("trusted_read_count");
    let mut legacy_sources = Vec::with_capacity(56);
    for seq in 0..55u64 {
        legacy_sources.push(json!({
            "surface": "http",
            "source": "http:source-aaaaaaaa",
            "event_type": "source_read_observed",
            "timestamp": "2026-01-01T00:00:00Z",
            "audit_seq": seq,
            "label": "TRUSTED_OBSERVED"
        }));
    }
    legacy_sources.push(json!({
        "surface": "shell",
        "source": "source-bbbbbbbb",
        "event_type": "taint_marked_untrusted",
        "timestamp": "2026-01-01T00:00:01Z",
        "audit_seq": 55,
        "label": "UNTRUSTED_READ"
    }));
    legacy["sessions"] = json!([
        {
            "session_id": "session-11111111",
            "ended": "command exited with code 75",
            "started_at": "2026-01-01T00:00:00Z",
            "last_event_at": "2026-01-01T00:00:01Z",
            "observed_sources": legacy_sources,
            "decisions": []
        }
    ]);
    legacy["pending_id"] = Value::Null;
    let base_len = serde_json::to_string(&legacy).unwrap().len();
    let exact_pad = (1024usize * 1024).saturating_sub(base_len);
    legacy["omitted"] = json!(format!(
        "{}{}",
        legacy["omitted"].as_str().unwrap(),
        "x".repeat(exact_pad)
    ));
    let exact_bytes = serde_json::to_string(&legacy).unwrap();
    assert_eq!(exact_bytes.len(), 1024 * 1024);

    let leg_dir = fx.tmp.join("legacy-exact-1mib");
    fs::create_dir_all(&leg_dir).unwrap();
    fs::write(leg_dir.join("handoff.json"), &exact_bytes).unwrap();
    fs::write(
        leg_dir.join("review-bundle.json"),
        json!({ "mode": "redacted_snapshot", "handoff": "handoff.json" }).to_string(),
    )
    .unwrap();

    let leg_reexport = Command::new(env!("CARGO_BIN_EXE_taintlock"))
        .args(["review", "--dir", p(&leg_dir), "--handoff", "--json"])
        .env("TMPDIR", &fx.tmp)
        .output()
        .unwrap();
    assert!(
        leg_reexport.status.success(),
        "{}",
        String::from_utf8_lossy(&leg_reexport.stderr)
    );
    assert_eq!(leg_reexport.stdout.len(), 1024 * 1024);
    let leg_json: Value = serde_json::from_slice(&leg_reexport.stdout).unwrap();
    assert!(leg_json["sessions"][0].get("untrusted_sources").is_none());
    assert_eq!(
        leg_json["sessions"][0]["observed_sources"],
        legacy["sessions"][0]["observed_sources"]
    );

    let leg_reopen = fx.tmp.join("legacy-reopened");
    fs::create_dir_all(&leg_reopen).unwrap();
    fs::write(leg_reopen.join("handoff.json"), &leg_reexport.stdout).unwrap();
    fs::write(
        leg_reopen.join("review-bundle.json"),
        json!({ "mode": "redacted_snapshot", "handoff": "handoff.json" }).to_string(),
    )
    .unwrap();
    let leg_text = text(&fx, &["--dir", p(&leg_reopen)]);
    assert!(
        leg_text.contains("55 trusted read(s) observed (listed in the JSON output)"),
        "{leg_text}"
    );
    assert!(leg_text.contains("source-bbbbbbbb -> UNTRUSTED_READ"));

    // Folded trusted rows without `trusted_read_count` also sum represented observations accurately.
    let mut folded = json_of(&fx, &["--pending-store", p(&fx.pending), "--handoff"]);
    folded["pending_id"] = json!(id.as_str());
    let fneeds = folded["still_needs_review"].as_object_mut().unwrap();
    fneeds.remove("trusted_read_count");
    fneeds.insert(
        "observed_sources".to_string(),
        json!([
            {
                "surface": "http",
                "source": "http:source-aaaaaaaa",
                "event_type": "source_read_observed",
                "timestamp": "2026-01-01T00:00:00Z",
                "audit_seq": 0,
                "label": "TRUSTED_OBSERVED",
                "repeat_count": 54,
                "last_audit_seq": 54
            },
            {
                "surface": "shell",
                "source": "source-bbbbbbbb",
                "event_type": "taint_marked_untrusted",
                "timestamp": "2026-01-01T00:00:01Z",
                "audit_seq": 55,
                "label": "UNTRUSTED_READ"
            }
        ]),
    );
    let fold_dir = fx.tmp.join("legacy-folded-trusted");
    fs::create_dir_all(&fold_dir).unwrap();
    fs::write(fold_dir.join("handoff.json"), folded.to_string()).unwrap();
    fs::write(
        fold_dir.join("review-bundle.json"),
        json!({ "mode": "redacted_snapshot", "handoff": "handoff.json" }).to_string(),
    )
    .unwrap();
    let fold_text = text(&fx, &["--dir", p(&fold_dir)]);
    assert!(
        fold_text.contains("55 trusted read(s) observed (listed in the JSON output)"),
        "{fold_text}"
    );
}
