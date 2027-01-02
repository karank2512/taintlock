//! Offline review projections from fictional audit events and simulated holds.
//! Only the review command runs. Shell commands in proposals are inert data.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

use serde_json::{json, Value};
use taintlock::audit::{
    AuditDecision::{self, Deny, Info, Kill},
    AuditEvent, AuditLogger, AuditSurface, OwaspTag,
};
use taintlock::lockfile::sha256_hex;
use taintlock::pending::{
    self, Clock, FixedClock, HoldConfig, Operator, PendingHoldGate, PendingStore, SystemClock,
};
use taintlock::taint::{GateClosure, SinkAction, SinkKind, TaintEventRecord, TaintSnapshot};
use tempfile::tempdir;

const SESSION: &str = "sess_fictional01";
const AUDIT: &[&str] = &["--audit", "audit.jsonl"];
const STORE: &[&str] = &["--pending-store", "pending"];
const INCOMPLETE: &str = "a tool call or a supervisor connection has no recorded end";

fn append(root: &Path, session: &str, events: &[(&str, AuditDecision, Value)]) {
    let mut log = AuditLogger::open(root.join("audit.jsonl")).unwrap();
    for &(kind, decision, ref details) in events {
        let surface = match kind {
            s if s.starts_with("mcp_") => AuditSurface::Mcp,
            s if s.starts_with("hook_") => AuditSurface::Supervisor,
            "egress_denied" | "secret_injection_denied" => AuditSurface::Http,
            _ => AuditSurface::Sandbox,
        };
        log.append(AuditEvent {
            session_id: session.into(),
            surface,
            event_type: kind.into(),
            decision,
            details: details.clone(),
            owasp_tag: OwaspTag::None,
            timestamp: None,
        })
        .unwrap();
    }
}

fn review(root: &Path, args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_taintlock"))
        .current_dir(root)
        .env("HOME", root)
        .env("TMPDIR", root)
        .arg("review")
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.contains('\x1b'));
    text
}

fn document(root: &Path, args: &[&str]) -> Value {
    let text = review(root, &[args, &["--json"]].concat());
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["review_schema_version"], 1);
    assert_eq!(v["read_only"], true);
    assert_eq!(v["simulated"], true);
    v
}

fn session(v: &Value) -> &Value {
    let sessions = v["audit"]["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 1);
    &sessions[0]
}

fn audit_finding(f: &Value, code: &str, id: &str, count: u64) {
    assert_eq!(f["code"], code);
    assert_eq!(f["session_id"], id);
    assert_eq!(f["count"], count);
    assert_eq!(f["evidence"], "audit");
    assert_eq!(f["simulated"], false);
    assert_eq!(f["pending_ids"], json!([]));
    let detail = f.get("detail").expect("detail key");
    if !detail.is_null() {
        let closures = [
            GateClosure::AwaitingSessionStart,
            GateClosure::SessionStartMissing,
            GateClosure::AuditFailed,
            GateClosure::OrphanCompletion,
            GateClosure::HookConfigChanged,
            GateClosure::UnsandboxedShell,
        ];
        assert!(
            closures.iter().any(|c| detail == c.as_str())
                || (code == "hook_evidence_incomplete" && detail == INCOMPLETE)
        );
    }
    let text = f["text"].as_str().unwrap();
    assert!(text.contains("RECORDED") && !text.contains(id));
}

fn one_finding<'a>(v: &'a Value, code: &str, count: u64) -> &'a Value {
    let s = session(v);
    assert_eq!(s["attention"], v["attention"]);
    let findings = v["attention"].as_array().expect("attention array");
    assert_eq!(findings.len(), 1);
    let f = &findings[0];
    audit_finding(f, code, s["session_id"].as_str().unwrap(), count);
    if v["view"] == "session" {
        assert_eq!(v["status"], "none");
        assert_eq!(v["answers"]["needs_review"]["needed"], false);
    }
    f
}

fn attention_line(text: &str) -> &str {
    let mut lines = text.lines().skip_while(|line| !line.starts_with("STATUS"));
    lines.next().unwrap();
    assert!(lines.next().unwrap().starts_with("ATTENTION"), "{text}");
    let line = lines.next().unwrap();
    assert!(line.trim_start().starts_with('!'));
    line
}

#[test]
fn t01_unprotected_start_is_visible_without_becoming_a_decision() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    append(
        root,
        SESSION,
        &[
            ("session_start", Info, json!({})),
            (
                "mcp_unsupervised_no_protection",
                Info,
                json!({"server":"demo_notes"}),
            ),
            ("session_end", Info, json!({"exit_code":0})),
        ],
    );
    for args in [AUDIT, &["--audit", "audit.jsonl", "--list"]] {
        let v = document(root, args);
        let s = session(&v);
        assert_eq!(s["decisions_total"], 0);
        assert_eq!(s["decisions"], json!([]));
        let text = review(root, args);
        assert!(
            text.contains("NOT gated"),
            "unprotected start missing: {text}"
        );
        let line = attention_line(&text);
        assert!(line.contains("RECORDED") && line.contains(SESSION));
        if v["view"] == "session" {
            assert!(
                text.contains("See ATTENTION above: 1 finding(s) outside the approval workflow.")
            );
        }
        assert_eq!(s["unprotected_mcp_starts"], 1);
        assert_eq!(s["hook_evidence"], "not recorded");
        let f = one_finding(&v, "mcp_unprotected", 1);
        assert!(f["text"].as_str().unwrap().contains("UNKNOWN"));
        assert_eq!(f["detail"], Value::Null);
    }
}

fn hook_failure(root: &Path, verdict: &str, reason: &str, ended: &str) {
    append(
        root,
        SESSION,
        &[
            (
                &format!("hook_session_{verdict}"),
                Deny,
                json!({"target":"demo","reason":reason}),
            ),
            (
                "session_end",
                Info,
                json!({"outcome":format!("hooks_{verdict}")}),
            ),
        ],
    );
    let v = document(root, AUDIT);
    let s = session(&v);
    assert_eq!(s["hook_evidence"], verdict);
    assert_eq!(s["ended"], ended);
    assert_eq!(s["decisions"][0]["category"], "session_integrity");
    let f = one_finding(&v, &format!("hook_evidence_{verdict}"), 1);
    assert!(f["text"].as_str().unwrap().contains("UNKNOWN"));
    if verdict == "invalidated" {
        assert_eq!(f["detail"], reason);
    } else {
        assert!(f["detail"].is_null() || f["detail"] == reason);
    }
    let text = review(root, AUDIT);
    assert!(text.contains(&format!(" | hooks {verdict}")));
    assert!(text.contains(&format!("session_integrity: {reason}")));
    assert!(!text.contains("1 action(s) were denied"));
    assert!(attention_line(&text).contains("RECORDED"));
}

#[test]
fn t02_invalidated_hooks_are_a_verdict_not_a_refused_action() {
    let dir = tempdir().unwrap();
    hook_failure(
        dir.path(),
        "invalidated",
        GateClosure::OrphanCompletion.as_str(),
        "stopped: the session's hook evidence was invalidated",
    );
}

#[test]
fn t03_incomplete_and_verified_hook_sessions_are_distinct() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    hook_failure(
        root,
        "incomplete",
        INCOMPLETE,
        "ended with incomplete hook evidence",
    );
    append(
        root,
        "sess_verified",
        &[
            ("hook_session_verified", Info, json!({})),
            ("session_end", Info, json!({"exit_code":0})),
        ],
    );
    let args = ["--audit", "audit.jsonl", "--session", "sess_verified"];
    let v = document(root, &args);
    let s = session(&v);
    assert_eq!(s["hook_evidence"], "verified");
    assert_eq!(s["decisions_total"], 0);
    assert_eq!(s["attention"], json!([]));
    assert_eq!(v["attention"], json!([]));
    let text = review(root, &args);
    assert!(text
        .lines()
        .any(|l| l.starts_with("SESSION") && l.contains(" | hooks verified")));
    assert!(!text.contains("ATTENTION"));

    append(
        root,
        "sess_worker",
        &[("session_end", Info, json!({"outcome":"worker_error"}))],
    );
    let latest = document(root, &["--audit", "audit.jsonl", "--latest"]);
    assert_eq!(session(&latest)["ended"], "stopped by a supervisor error");
    assert_eq!(latest["attention"], json!([]));
}

fn stops(root: &Path, server: &str, reason: &str) {
    append(
        root,
        SESSION,
        &[
            (
                "mcp_rug_pull_killed",
                Kill,
                json!({
                    "server":server, "trigger":"tools/list", "kill_ms":2,
                    "expected_sha256":"a".repeat(64), "actual_sha256":"b".repeat(64)
                }),
            ),
            (
                "mcp_schema_pin_denied",
                Deny,
                json!({"server":server,"reason":reason,"kill_ms":3}),
            ),
        ],
    );
}

#[test]
fn t04_server_stops_have_reasons_and_a_separate_total() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    stops(root, "demo_notes", "demo pin refused\x1b");
    let v = document(root, AUDIT);
    let decisions = session(&v)["decisions"].as_array().unwrap();
    assert_eq!(decisions.len(), 2);
    for d in decisions {
        assert_eq!(d["category"], "mcp_server_stopped");
        assert_eq!(d["policy_rule"], Value::Null);
    }
    one_finding(&v, "mcp_server_stopped", 2);
    let text = review(root, AUDIT);
    assert!(!text.contains("action(s) were denied"));
    assert!(text.contains("2 MCP server stop(s)"));
    let mut lines = text.lines();
    for (event, reason) in [
        ("mcp_rug_pull_killed", "reason not recorded"),
        ("mcp_schema_pin_denied", r"demo pin refused\u{1b}"),
    ] {
        lines
            .find(|l| l.trim_start().starts_with("Decision") && l.contains(event))
            .unwrap();
        let why = lines
            .next()
            .unwrap()
            .trim_start()
            .strip_prefix("Why")
            .unwrap();
        assert_eq!(why.trim_start(), format!("mcp_server_stopped: {reason}"));
    }
}

#[test]
fn t05_closed_gates_are_not_a_policy_deny() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    append(
        root,
        SESSION,
        &[
            (
                "taint_sink_denied",
                Deny,
                json!({
                    "policy_rule":"gates_closed", "pre_human_verdict":"deny", "sink_kind":"external_http_write"
                }),
            ),
            (
                "egress_denied",
                Deny,
                json!({"reason":GateClosure::AwaitingSessionStart.as_str()}),
            ),
        ],
    );
    let v = document(root, AUDIT);
    let decisions = session(&v)["decisions"].as_array().unwrap();
    assert_eq!(decisions.len(), 2);
    assert_eq!(
        decisions[0]["policy_rule"]["policy_rule_id"],
        "gates_closed"
    );
    let text = review(root, AUDIT);
    assert!(!text.contains("refused outright by a deny rule"), "{text}");
    assert!(text.contains("No policy rule decided these"));
    assert!(text.contains("2 action(s) were denied"));
    for d in decisions {
        assert_eq!(d["category"], "session_integrity");
    }
    one_finding(&v, "gates_closed_refusals", 2);
}

#[test]
fn t06_mixed_refusal_counts_add_up() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    append(
        root,
        SESSION,
        &[
            (
                "taint_sink_denied",
                Deny,
                json!({
                    "target":"demo.test","policy_rule":"untrusted_sink_deny","pre_human_verdict":"deny"
                }),
            ),
            (
                "mcp_sink_denied",
                Deny,
                json!({"server":"demo_notes","tool":"publish","evaluation_record":"unavailable"}),
            ),
            (
                "egress_denied",
                Deny,
                json!({"host":"fictional.test","reason":"host not allowed"}),
            ),
            ("secret_injection_denied", Deny, json!({})),
        ],
    );
    let v = document(root, AUDIT);
    let summary = v["answers"]["needs_review"]["text"].as_str().unwrap();
    assert!(review(root, AUDIT).contains(summary));
    let (total, rest) = summary.split_once(" action(s) were denied").unwrap();
    let counts: Vec<usize> = rest
        .match_indices(" of them:")
        .map(|(i, _)| {
            rest[..i]
                .split_whitespace()
                .next_back()
                .unwrap()
                .parse()
                .unwrap()
        })
        .collect();
    assert_eq!(total, "4");
    assert_eq!(
        counts.iter().sum::<usize>(),
        total.parse::<usize>().unwrap(),
        "{summary}"
    );
    assert_eq!(counts, [1, 1, 2]);
    let categories: Vec<_> = session(&v)["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["category"].as_str().unwrap())
        .collect();
    assert_eq!(
        categories,
        ["policy", "mcp_unsupervised", "boundary", "boundary"]
    );
    one_finding(&v, "mcp_unsupervised_refused", 1);
}

#[test]
fn t07_known_denials_and_kills_have_fixed_categories() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let cases = [
        ("hook_call_conflict", Deny, "session_integrity"),
        ("hook_orphan_completion", Deny, "session_integrity"),
        ("hook_session_incomplete", Deny, "session_integrity"),
        ("hook_session_invalidated", Deny, "session_integrity"),
        ("hook_unsandboxed_shell", Deny, "session_integrity"),
        ("hook_sink_refused", Deny, "boundary"),
        ("hook_tool_denied", Deny, "boundary"),
        ("egress_denied", Deny, "boundary"),
        ("shell_egress_denied", Deny, "boundary"),
        ("shell_socks_refused", Deny, "boundary"),
        ("http_body_too_large", Deny, "boundary"),
        ("http_upgrade_denied", Deny, "boundary"),
        ("ipc_auth_denied", Deny, "boundary"),
        ("mcp_malformed_message_killed", Kill, "mcp_server_stopped"),
        ("mcp_oversized_response_killed", Kill, "mcp_server_stopped"),
        ("mcp_rug_pull_killed", Kill, "mcp_server_stopped"),
        ("mcp_schema_pin_denied", Deny, "mcp_server_stopped"),
        ("mcp_sink_denied", Deny, "policy"),
        ("plaintext_secret_denied", Deny, "boundary"),
        ("secret_injection_denied", Deny, "boundary"),
        ("taint_clear_denied", Deny, "boundary"),
        ("taint_sink_approval_late", Deny, "policy"),
        ("taint_sink_approval_undelivered", Deny, "policy"),
        ("taint_sink_denied", Deny, "policy"),
        ("fictional_refusal", Deny, "other"),
    ];
    let events = cases.map(|(name, decision, _)| {
        let details = match name {
            "mcp_sink_denied" => json!({"evaluation_record":"supervisor"}),
            "egress_denied" => {
                json!({"reason":format!("{} today", GateClosure::AuditFailed.as_str())})
            }
            _ => json!({}),
        };
        (name, decision, details)
    });
    append(root, SESSION, &events);
    let v = document(root, AUDIT);
    let s = session(&v);
    let decisions = s["decisions"].as_array().unwrap();
    assert_eq!(decisions.len(), cases.len());
    for (d, (name, _, category)) in decisions.iter().zip(cases) {
        assert_eq!(d["event_type"], name);
        assert_eq!(d["category"], category, "{name}");
    }
    assert_eq!(s["hook_evidence"], "invalidated");

    // Evict every original decision. Findings still count the entire session.
    append(
        root,
        SESSION,
        &vec![("egress_denied", Deny, json!({})); 256],
    );
    let noisy = document(root, AUDIT);
    let s = session(&noisy);
    assert_eq!(s["decisions"].as_array().unwrap().len(), 256);
    assert_eq!(s["decisions_total"], cases.len() + 256);
    let findings = noisy["attention"].as_array().unwrap();
    assert_eq!(findings.len(), 2);
    for (code, count) in [("hook_evidence_invalidated", 1), ("mcp_server_stopped", 4)] {
        let f = findings.iter().find(|f| f["code"] == code).unwrap();
        audit_finding(f, code, SESSION, count);
    }
}

fn hold(root: &Path, now: u64, body: &str) -> String {
    let workspace = root.join("workspace");
    let tmp_root = root.join("session-tmp");
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&tmp_root).unwrap();
    let gate = PendingHoldGate::new(
        HoldConfig {
            pending_dir: root.join("pending"),
            mock_sink_dir: root.join("sink"),
            workspace,
            tmp_root,
            audit_path: None,
            ttl_ms: 3_600_000,
            job_key: None,
        },
        Box::new(FixedClock(now)),
    )
    .unwrap();
    let argv = ["issue", "comment", "42", "--body", body].map(str::to_owned);
    let path = argv.join(" ");
    let action = SinkAction {
        surface: AuditSurface::Shell,
        kind: SinkKind::ShellNetworkWrite,
        target: "gh".into(),
        method: argv[0].clone(),
        summary: format!("gh {path}"),
        payload_sha256: Some(sha256_hex(path.as_bytes())),
        path,
    };
    let snapshot = TaintSnapshot {
        clean: false,
        untrusted_read: true,
        sensitive_read: false,
        sources: vec![TaintEventRecord {
            label: "UNTRUSTED_READ".into(),
            surface: AuditSurface::Mcp,
            source: "demo_notes.read_issue".into(),
            timestamp: "2026-01-01T00:00:00.000Z".into(),
        }],
    };
    let receipt = gate
        .create_held(
            SESSION,
            &action,
            &action.action_sha256(),
            Some(&argv),
            &snapshot,
        )
        .unwrap();
    gate.commit(&receipt.pending_id).unwrap();
    receipt.pending_id
}

#[test]
fn t08_newest_refusal_points_to_older_waiting_items() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let now = SystemClock.now_unix_ms();
    let older = hold(root, now - 60_000, "older");
    let newer = hold(root, now, "newer");
    let store = PendingStore::open(&root.join("pending")).unwrap();
    let proposal = store.load(&older).unwrap().verified_proposal().unwrap();
    let expiry = proposal["expires_at"].as_str().unwrap();
    pending::refuse(
        &store,
        &newer,
        &Operator::new(&SystemClock).with_sink(&root.join("sink")),
    )
    .unwrap();

    let v = document(root, STORE);
    assert_eq!(v["pending_id"], newer);
    assert_eq!(v["status"], "refused");
    assert_eq!(v["other_items"]["waiting_for_you"], 1);
    let text = review(root, STORE);
    let line = attention_line(&text);
    assert!(line.contains("SIMULATED") && line.contains(&older) && line.contains(expiry));
    assert!(text.contains("See ATTENTION above: 1 finding(s) outside the approval workflow."));
    let findings = v["attention"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    let f = &findings[0];
    assert_eq!(f["code"], "items_waiting");
    assert_eq!(f["evidence"], "pending_store");
    assert_eq!(f["simulated"], true);
    assert_eq!(f["count"], 1);
    assert!(f.get("session_id").is_some());
    assert_eq!(f["pending_ids"], json!([older]));
    assert_eq!(f["soonest_expires_at"], expiry);
    assert_eq!(f.get("detail"), Some(&Value::Null));
    let message = f["text"].as_str().unwrap();
    assert!(message.contains("SIMULATED") && !message.contains(&older));
    let selected = document(root, &["--pending-store", "pending", "--id", &older]);
    assert_eq!(selected["status"], "pending");
    assert_eq!(selected["attention"], json!([]));

    // The soonest expiry still matters when its id falls outside the ten shown.
    let ids: Vec<_> = (1..=10)
        .map(|i| hold(root, now - i * 1000, &format!("note {i}")))
        .collect();
    append(
        root,
        SESSION,
        &[("mcp_unsupervised_no_protection", Info, json!({}))],
    );
    append(
        root,
        "sess_other",
        &[("mcp_unsupervised_no_protection", Info, json!({}))],
    );
    let args = [STORE, AUDIT].concat();
    let item = document(root, &args);
    let findings = item["attention"].as_array().unwrap();
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0]["code"], "items_waiting");
    assert_eq!(findings[0]["pending_ids"], json!(ids));
    assert_eq!(findings[0]["count"], 11);
    assert_eq!(findings[0]["soonest_expires_at"], expiry);
    audit_finding(&findings[1], "mcp_unprotected", SESSION, 1);
    let text = review(root, &args);
    assert!(text
        .lines()
        .any(|l| l.contains("RECORDED") && l.contains(SESSION)));
    assert!(!text.contains("sess_other"));
    let list = document(root, &[&args[..], &["--list"]].concat());
    let findings = list["attention"].as_array().unwrap();
    assert_eq!(findings.len(), 2);
    audit_finding(&findings[0], "mcp_unprotected", "sess_other", 1);
    audit_finding(&findings[1], "mcp_unprotected", SESSION, 1);
}

fn snapshot(root: &Path) -> BTreeMap<PathBuf, (SystemTime, String)> {
    let mut files = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        let meta = fs::symlink_metadata(&path).unwrap();
        let digest = if meta.is_dir() {
            stack.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
            "directory".into()
        } else {
            assert!(meta.is_file());
            sha256_hex(&fs::read(&path).unwrap())
        };
        files.insert(path, (meta.modified().unwrap(), digest));
    }
    files
}

#[test]
fn t09_all_review_views_preserve_files_and_mtimes() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    stops(root, "demo_notes", "demo pin refused");
    hold(root, SystemClock.now_unix_ms(), "demo note");
    let before = snapshot(root);
    for inputs in [AUDIT, &[STORE, AUDIT].concat()] {
        for view in [&[][..], &["--list"], &["--handoff"]] {
            let args = [inputs, view].concat();
            review(root, &args);
            assert_eq!(snapshot(root), before, "text {args:?}");
            document(root, &args);
            assert_eq!(snapshot(root), before, "JSON {args:?}");
        }
    }
}

#[test]
fn t10_handoff_and_attention_do_not_copy_private_markers() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let markers = [
        "fictional_hook_reason",
        "fictional_server_name",
        "fictional_pin_reason",
    ];
    append(
        root,
        SESSION,
        &[(
            "hook_session_invalidated",
            Deny,
            json!({"reason":markers[0]}),
        )],
    );
    stops(root, markers[1], markers[2]);
    append(
        root,
        SESSION,
        &[("session_end", Info, json!({"outcome":"hooks_invalidated"}))],
    );
    let v = document(root, AUDIT);
    let s = session(&v);
    let args = ["--audit", "audit.jsonl", "--handoff"];
    let text = review(root, &args);
    let handoff = document(root, &args);
    let encoded = handoff.to_string();
    for marker in markers {
        assert!(s["decisions"].to_string().contains(marker));
        assert!(!text.contains(marker) && !encoded.contains(marker));
    }
    for key in [
        "attention",
        "category",
        "hook_evidence",
        "unprotected_mcp_starts",
    ] {
        assert!(!encoded.contains(&format!("\"{key}\":")));
        assert!(!text.contains(&format!("\"{key}\"")));
    }
    assert!(!text.contains("ATTENTION"));
    assert_eq!(handoff["sessions"][0]["ended"], s["ended"]);

    // Older reviews have neither projection. Once present, check both copies.
    if v.get("attention").is_some()
        || s.get("hook_evidence").is_some()
        || s.get("attention").is_some()
    {
        assert_eq!(v["attention"], s["attention"]);
        let findings = v["attention"].as_array().unwrap();
        assert_eq!(findings.len(), 2);
        for (code, count) in [("hook_evidence_invalidated", 1), ("mcp_server_stopped", 2)] {
            let f = findings.iter().find(|f| f["code"] == code).unwrap();
            audit_finding(f, code, SESSION, count);
            assert_eq!(f["detail"], Value::Null);
            for marker in markers {
                assert!(!f.to_string().contains(marker));
            }
        }
    }
}

#[test]
fn t11_clean_session_and_single_hold_have_no_findings() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    append(
        root,
        SESSION,
        &[
            ("session_start", Info, json!({})),
            (
                "source_read_observed",
                Info,
                json!({"source":"demo_notes.read","classification":"trusted"}),
            ),
            ("session_end", Info, json!({"exit_code":0})),
        ],
    );
    hold(root, SystemClock.now_unix_ms(), "only hold");
    let clean = document(root, AUDIT);
    let s = session(&clean);
    assert_eq!(s["trusted_read_count"], 1);
    assert_eq!(s["ended"], "command exited with code 0");
    let item = document(root, STORE);
    assert_eq!(item["status"], "pending");
    for args in [AUDIT, STORE] {
        assert!(!review(root, args).contains("ATTENTION"));
    }
    // The original schema has no attention keys. New projections must use [].
    if [&clean, s, &item]
        .iter()
        .any(|v| v.get("attention").is_some())
        || s.get("hook_evidence").is_some()
    {
        assert_eq!(clean["attention"], json!([]));
        assert_eq!(s["attention"], json!([]));
        assert_eq!(item["attention"], json!([]));
        assert_eq!(s["hook_evidence"], "not recorded");
        assert_eq!(s["unprotected_mcp_starts"], 0);
    }
}
