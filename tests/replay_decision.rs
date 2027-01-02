//! Offline decision replay. Inputs are the fictional generated fixtures, plus one log written
//! by the real supervisor during `taintlock demo` and small logs of hook records. Nothing here
//! uses the network.
#![cfg(unix)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{json, Value};
use taintlock::audit::{
    compute_record_hash, AuditDecision, AuditEvent, AuditLogger, AuditRecord, AuditSurface,
    OwaspTag, GENESIS_PREV_HASH,
};
use taintlock::config::Config;
use taintlock::lockfile::sha256_hex;
use taintlock::replay::{analyze, load_trace, HYPOTHETICAL};
use tempfile::{tempdir, TempDir};

const RECORDED: &str = "recorded";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/replay-v1")
}

fn policy_path(name: &str) -> String {
    let path = root().join(format!("policies/{name}.yaml"));
    path.to_str().unwrap().to_string()
}

fn policy(name: &str) -> Config {
    Config::from_file(Path::new(&policy_path(name))).unwrap()
}

/// The recorded policy with one edit.
fn edited_policy(edit: impl Fn(&mut Config)) -> Config {
    let mut cfg = policy(RECORDED);
    edit(&mut cfg);
    cfg.validate().unwrap();
    cfg
}

fn manifest() -> Vec<Value> {
    let text = fs::read_to_string(root().join("manifest.json")).unwrap();
    let manifest: Value = serde_json::from_str(&text).unwrap();
    manifest["fixtures"].as_array().unwrap().clone()
}

fn fixture(name: &str) -> PathBuf {
    root().join(format!("{name}.jsonl"))
}

fn replay(trace: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_taintlock"))
        .arg("replay")
        .arg("--trace")
        .arg(trace)
        .args(args)
        .output()
        .unwrap()
}

fn json_out(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&out.stderr)))
}

fn check(trace: &Path) -> (Value, i32) {
    let out = replay(trace, &["--policy", &policy_path(RECORDED), "--json"]);
    (json_out(&out), out.status.code().unwrap())
}

fn compare_with(trace: &Path, candidate: &str, more: &[&str]) -> (Value, i32) {
    let (baseline, candidate) = (policy_path(RECORDED), policy_path(candidate));
    let mut args = vec![
        "--baseline-policy",
        &baseline,
        "--candidate-policy",
        &candidate,
        "--json",
    ];
    args.extend(more);
    let out = replay(trace, &args);
    (json_out(&out), out.status.code().unwrap())
}

/// Analyse in-process with an edited candidate policy.
fn analyze_with(trace: &[u8], candidate: &Config) -> Value {
    let baseline = policy(RECORDED);
    let trace = load_trace(trace, &baseline).unwrap();
    analyze(&trace, &baseline, Some(candidate)).unwrap().0
}

fn python(script: &str, args: &[&str]) -> Output {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/replay_reader");
    Command::new("python3")
        .args(["-I", "-S"])
        .arg(dir.join(script))
        .args(args)
        .output()
        .unwrap()
}

fn reader(args: &[&str]) -> Output {
    python("inspect_replay.py", args)
}

fn redaction_checker(file: &Path) -> Output {
    python("check_redaction.py", &[file.to_str().unwrap()])
}

fn assert_reader_accepts(bundle: &Path) -> String {
    assert_eq!(redaction_checker(bundle).status.code(), Some(0));
    let bundle = bundle.to_str().unwrap();
    let redaction = reader(&["--check-redaction", bundle]);
    let text = String::from_utf8(redaction.stdout).unwrap();
    assert_eq!(redaction.status.code(), Some(0), "{text}");
    let out = reader(&[bundle]);
    let text = String::from_utf8(out.stdout).unwrap();
    let errors = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{text}{errors}");
    text
}

fn decision<'a>(report: &'a Value, section: &str, seq: u64) -> &'a Value {
    let rows = report[section]["decisions"].as_array().unwrap();
    let wanted = format!("evt:{seq}");
    rows.iter().find(|r| r["event_ref"] == wanted).unwrap()
}

/// A fixture exported as a redacted trace, one JSON value per line.
fn exported(name: &str) -> Vec<Value> {
    let dir = tempdir().unwrap();
    let out = dir.path().join("trace.jsonl");
    let args = [
        "--policy",
        &policy_path(RECORDED),
        "--export-trace",
        out.to_str().unwrap(),
    ];
    assert!(replay(&fixture(name), &args).status.code().is_some());
    fs::read_to_string(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn jsonl(lines: &[Value]) -> String {
    let lines: Vec<String> = lines.iter().map(Value::to_string).collect();
    lines.join("\n") + "\n"
}

/// Written to its own directory, because nothing can be exported next to a trace.
fn write_trace(dir: &TempDir, lines: &[Value]) -> PathBuf {
    let path = dir.path().join("input/edited.jsonl");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, jsonl(lines)).unwrap();
    path
}

/// Content, modification time and inode of every file below `dir`.
fn tree(dir: &Path) -> BTreeMap<PathBuf, (String, i64, i64, u64)> {
    let mut out = BTreeMap::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(tree(&path));
        } else {
            let m = fs::metadata(&path).unwrap();
            let hash = sha256_hex(&fs::read(&path).unwrap());
            out.insert(path, (hash, m.mtime(), m.mtime_nsec(), m.ino()));
        }
    }
    out
}

#[test]
fn every_fixture_family_gets_exactly_the_expected_classification() {
    let mut families = BTreeSet::new();
    for case in manifest() {
        let file = case["file"].as_str().unwrap();
        families.insert(case["family"].as_str().unwrap().to_string());
        assert_eq!(
            sha256_hex(&fs::read(root().join(file)).unwrap()),
            case["sha256"].as_str().unwrap()
        );
        let (report, code) = check(&root().join(file));
        let f = &report["faithfulness"];

        let expected = case["decisions"].as_array().unwrap();
        let actual = f["decisions"].as_array().unwrap();
        assert_eq!(
            actual.len(),
            expected.len(),
            "{file}: no decision is dropped"
        );
        for (got, want) in actual.iter().zip(expected) {
            assert_eq!(got["event_ref"], format!("evt:{}", want["seq"]), "{file}");
            assert_eq!(got["outcome"], want["outcome"], "{file} {got}");
            assert_eq!(got["reason"], want["reason"], "{file} {got}");
            if want["outcome"] == "match" {
                assert_eq!(got["actual"]["verdict"], want["verdict"], "{file} {got}");
            }
        }
        assert_eq!(f["mismatches"], 0, "{file}");
        assert_eq!(f["reads"]["mismatches"], json!([]), "{file}");
        assert_eq!(report["trace"]["duplicates"], case["duplicates"], "{file}");
        assert_eq!(code, if f["matches"] == 0 { 4 } else { 0 }, "{file}");

        let t = &report["trace"];
        let parts = [
            "decisions",
            "duplicates",
            "without_decision",
            "gaps",
            "source_and_state",
        ];
        let sum: u64 = parts.iter().map(|k| t[k].as_u64().unwrap()).sum();
        assert_eq!(t["records"], sum, "{file}: every record is accounted for");
    }
    let all: Vec<String> = (1..=8).map(|n| format!("F{n}")).collect();
    assert_eq!(families.into_iter().collect::<Vec<_>>(), all);
}

#[test]
fn fixtures_regenerate_identically_and_accept_private_seeds() {
    let generate = |args: &[&str]| {
        Command::new("python3")
            .args(["-I", "-S"])
            .arg(root().join("generate.py"))
            .args(args)
            .output()
            .unwrap()
    };
    let checked = generate(&["--check"]);
    let text = String::from_utf8_lossy(&checked.stdout).into_owned();
    assert!(checked.status.success(), "{text}");

    let dir = tempdir().unwrap();
    let out = dir.path().to_str().unwrap();
    // An arbitrary seed that is not in the committed set.
    let made = generate(&["--out", out, "--split", "holdout", "--seed", "F7:987654321"]);
    assert!(made.status.success());
    let (report, code) = check(&dir.path().join("F7/987654321.jsonl"));
    assert_eq!(
        (code, &report["faithfulness"]["status"]),
        (0, &json!("faithful"))
    );
}

#[test]
fn a_mismatch_is_named_and_leaves_no_candidate_output_anywhere() {
    let mut lines = exported("F5/5001");
    // Event 2 was allowed in a clean session. Claim that it was refused.
    let recorded = &mut lines[3]["event"]["recorded"];
    assert_eq!(recorded["verdict"], "allow");
    recorded["verdict"] = json!("deny");
    recorded["rule"] = json!("untrusted_sink_deny");
    let dir = tempdir().unwrap();
    let trace = write_trace(&dir, &lines);

    let (report, code) = check(&trace);
    assert_eq!(code, 3);
    let f = &report["faithfulness"];
    assert_eq!((&f["matches"], &f["mismatches"]), (&json!(2), &json!(1)));
    let row = decision(&report, "faithfulness", 2);
    assert_eq!(row["outcome"], "mismatch");
    assert_eq!(row["expected"]["verdict"], "deny");
    assert_eq!(
        row["actual"],
        json!({"verdict": "allow", "rule": "clean_session_allow"})
    );
    let text = replay(&trace, &["--policy", &policy_path(RECORDED)]);
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(text.contains("MISMATCH  evt:2"), "{text}");
    assert!(text.contains("NOT FAITHFUL, mismatch at seq 2\n"), "{text}");

    let bundle = dir.path().join("bundle.json");
    let more = ["--export-redacted", bundle.to_str().unwrap()];
    let (report, code) = compare_with(&trace, "shell-deny", &more);
    assert_eq!(code, 3);
    assert_eq!(report["faithfulness"]["mismatch_seqs"], json!([2]));
    let why = "the recorded policy did not reproduce every recorded verdict; inspect the mismatches first";
    assert_eq!(
        report["comparison"],
        json!({"status": "refused", "why": why})
    );
    assert_eq!(report["candidate_policy"], Value::Null);
    let exported: Value = serde_json::from_slice(&fs::read(&bundle).unwrap()).unwrap();
    assert_eq!(exported["comparison"], report["comparison"]);
    let shown = assert_reader_accepts(&bundle);
    assert!(shown.contains("MISMATCH"), "{shown}");
    assert!(!shown.contains("candidate:"), "{shown}");

    let (baseline, candidate) = (policy_path(RECORDED), policy_path("shell-deny"));
    let mut args = vec![
        "--baseline-policy",
        &baseline,
        "--candidate-policy",
        &candidate,
    ];
    let text = replay(&trace, &args);
    assert_eq!(text.status.code(), Some(3));
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(text.contains("mismatch at seq 2\n"), "{text}");
    assert!(text.contains("NOT COMPARED"), "{text}");
    for line in ["CHANGED ", "UNCHANGED ", "First divergence"] {
        assert!(!text.contains(line), "{text}");
    }
    // There is no option to compare anyway.
    args.push("--inspect-mismatches");
    let out = replay(&trace, &args);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());

    // A bundle that claims a comparison despite the mismatch is caught.
    let clean = dir.path().join("clean.json");
    let more = ["--export-redacted", clean.to_str().unwrap()];
    compare_with(&fixture("F5/5001"), "shell-deny", &more);
    let mut forged: Value = serde_json::from_slice(&fs::read(&clean).unwrap()).unwrap();
    forged["events"] = exported["events"].clone();
    forged["faithfulness"] = exported["faithfulness"].clone();
    let path = dir.path().join("forged.json");
    fs::write(&path, forged.to_string()).unwrap();
    let out = reader(&[path.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty());
}

#[test]
fn a_misclassified_read_is_named_and_refuses_the_comparison_too() {
    let mut lines = exported("F5/5001");
    let read = lines
        .iter_mut()
        .find(|l| l["event"]["type"] == "source" && l["event"]["classification"] == "untrusted")
        .unwrap();
    read["event"]["classification"] = json!("trusted");
    let seq = read["seq"].clone();
    let dir = tempdir().unwrap();
    let (report, code) = compare_with(&write_trace(&dir, &lines), "shell-deny", &[]);
    assert_eq!(code, 3);
    assert_eq!(report["faithfulness"]["mismatch_seqs"], json!([seq]));
    assert!(report["comparison"].get("decisions").is_none());
}

#[test]
fn a_policy_other_than_the_recorded_one_proves_nothing() {
    let out = replay(
        &fixture("F1/1001"),
        &["--policy", &policy_path("shell-deny"), "--json"],
    );
    assert_eq!(out.status.code(), Some(4));
    let report = json_out(&out);
    assert_eq!(
        report["faithfulness"]["excluded_by_reason"],
        json!({"policy_hash_mismatch": 1})
    );
}

#[test]
fn legacy_records_are_listed_as_insufficient_evidence_never_as_agreement() {
    let (report, code) = compare_with(&fixture("F8/8001"), "shell-deny", &[]);
    assert_eq!(code, 4);
    let f = &report["faithfulness"];
    assert_eq!(f["coverage"], "0/5 (0.0%)");
    assert_eq!(
        f["excluded_by_reason"],
        json!({"missing_replay_fields": 3, "pre_human_verdict_ambiguous": 2})
    );
    // The verdict an old event name implies is shown apart from the agreement count.
    let rows = f["decisions"].as_array().unwrap();
    let consistent = rows.iter().filter(|r| r["consistent_not_exact"] == true);
    assert_eq!(consistent.count(), 3);
    assert_eq!(report["comparison"]["status"], "refused");
    assert!(report["comparison"].get("decisions").is_none());
    assert_eq!(report["candidate_policy"], Value::Null);
}

/// The audit log of a fixture with one more MCP record before its only decision, chained again.
fn with_mcp_record(name: &str, event_type: &str, decision: AuditDecision) -> String {
    let mut records: Vec<AuditRecord> = fs::read_to_string(fixture(name))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let at = records
        .iter()
        .position(|r| r.event_type == "taint_sink_held_pending")
        .unwrap();
    let mut added = records[at].clone();
    added.surface = AuditSurface::Mcp;
    added.event_type = event_type.to_string();
    added.owasp_tag = OwaspTag::Asi04;
    added.decision = decision;
    added.details = json!({"server": "tracker", "reason": "fictional"});
    records.insert(at, added);

    let mut prev_hash = GENESIS_PREV_HASH.to_string();
    let mut out = String::new();
    for (seq, record) in records.iter_mut().enumerate() {
        record.seq = seq as u64;
        record.prev_hash = prev_hash;
        record.entry_hash = compute_record_hash(record).unwrap();
        prev_hash = record.entry_hash.clone();
        out.push_str(&serde_json::to_string(record).unwrap());
        out.push('\n');
    }
    out
}

#[test]
fn a_refused_mcp_server_message_is_no_gap_and_later_decisions_still_match() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let run = |event_type: &str, decision: AuditDecision| {
        let log = with_mcp_record("F1/1001", event_type, decision);
        let trace = load_trace(log.as_bytes(), &policy(RECORDED)).unwrap();
        let events = serde_json::to_value(&trace.events).unwrap();
        let of_type = |kind: &str| {
            let events = events.as_array().unwrap().iter();
            events.filter(|e| e["event"]["type"] == kind).count()
        };
        fs::write(&path, log).unwrap();
        let (report, code) = check(&path);
        let f = report["faithfulness"].clone();
        (of_type("gap"), of_type("non_decision"), f, code)
    };

    // An event of the same shape with an unknown name does end the evidence.
    let (gaps, known_before, f, code) = run("fictional_future_event", AuditDecision::Kill);
    assert_eq!((gaps, code), (1, 4), "{f}");
    assert_eq!(f["matches"], 0);
    assert_eq!(f["decisions"][0]["reason"], "state_unknown_after_gap");

    for (event_type, decision) in [
        ("mcp_malformed_message_killed", AuditDecision::Kill),
        ("mcp_unsolicited_response_dropped", AuditDecision::Deny),
    ] {
        let (gaps, known, f, code) = run(event_type, decision);
        assert_eq!((gaps, code), (0, 0), "{event_type}: {f}");
        assert_eq!(known, known_before + 1, "{event_type}");
        assert_eq!(f["matches"], 1, "{event_type}: {f}");
        assert_eq!(f["insufficient_evidence"], 0, "{event_type}: {f}");
        assert_eq!(f["decisions"][0]["outcome"], "match", "{event_type}");
        assert_eq!(f["decisions"][0]["reason"], Value::Null, "{event_type}");
    }
}

#[test]
fn a_changed_source_class_truncates_everything_after_the_first_divergence() {
    // One tool, two resources: only the handbook resource changes class.
    let (report, code) = compare_with(&fixture("F5/5001"), "handbook-untrusted", &[]);
    assert_eq!(code, 0);
    let c = &report["comparison"];
    assert_eq!(c["estimate_label"], HYPOTHETICAL);
    assert_eq!(c["first_divergence"]["event_ref"], "evt:2");
    assert_eq!(c["first_divergence"]["change"], "allow->prompt");
    let changed = c["changed_settings"].as_array().unwrap();
    assert_eq!(changed.len(), 1);
    assert_eq!(
        changed[0],
        json!({
            "setting": "mcp_servers.srv:p0.resource_rules.rule:p0.0.source",
            "baseline": "trusted", "candidate": "untrusted", "supporting_events": ["evt:2"],
        })
    );
    assert_eq!(
        decision(&report, "comparison", 2)["candidate_input"]["evidence"],
        json!(["evt:1"])
    );
    for seq in [6, 7] {
        let row = decision(&report, "comparison", seq);
        assert_eq!(row["status"], "unknown");
        assert_eq!(row["basis"], "truncated");
        assert_eq!(row["reason"], "dependent_on_divergent_path");
        assert!(row.get("candidate").is_none());
    }
    assert_eq!(
        c["counts"],
        json!({"changed": 1, "unchanged": 0, "hypothetical": 0, "unknown": 2})
    );
    let prefix = &c["verdicts"]["recorded_prefix"];
    assert_eq!(prefix["review_required"]["delta"], 1);
    assert_eq!(prefix["permitted"]["delta"], -1);
}

/// Everything after `seq` in its session must be truncated, and the totals must be disjoint.
fn assert_truncated_after(report: &Value, seq: u64) {
    let c = &report["comparison"];
    let session = &decision(report, "comparison", seq)["session"];
    let number = |row: &Value| -> u64 { row["event_ref"].as_str().unwrap()[4..].parse().unwrap() };
    let mut later = 0;
    for row in c["decisions"].as_array().unwrap() {
        if row["session"] == *session && number(row) > seq {
            later += 1;
            assert_eq!(row["basis"], "truncated", "{row}");
            assert_eq!(row["status"], "unknown", "{row}");
            assert_eq!(row["reason"], "dependent_on_divergent_path", "{row}");
            assert!(row.get("candidate").is_none(), "{row}");
        }
    }
    assert!(later > 0, "the case has later decisions");
    assert_disjoint(report);
}

fn assert_disjoint(report: &Value) {
    let c = &report["comparison"];
    let counts = c["counts"].as_object().unwrap();
    let keys: Vec<&String> = counts.keys().collect();
    assert_eq!(keys, ["changed", "hypothetical", "unchanged", "unknown"]);
    let sum: u64 = counts.values().map(|n| n.as_u64().unwrap()).sum();
    assert_eq!(c["decisions_total"], sum);
    assert_eq!(report["faithfulness"]["decisions_total"], sum);
    // The firm totals describe the same decisions.
    let prefix = &c["verdicts"]["recorded_prefix"];
    let firm: u64 = ["permitted", "review_required", "refused"]
        .iter()
        .map(|k| prefix[k]["candidate"].as_u64().unwrap())
        .sum();
    let count = |key: &str| c["counts"][key].as_u64().unwrap();
    assert_eq!(firm, count("changed") + count("unchanged"));
    let changes = c["changes"].as_object().unwrap().values();
    assert_eq!(
        changes.map(|n| n.as_u64().unwrap()).sum::<u64>(),
        count("changed")
    );
}

#[test]
fn removing_a_prompt_that_was_not_approved_makes_the_rest_unknown() {
    let (report, code) = compare_with(&fixture("F2/2003"), "shell-deny", &[]);
    assert_eq!(code, 0);
    let c = &report["comparison"];
    assert_eq!(c["first_divergence"]["event_ref"], "evt:5");
    assert_eq!(c["first_divergence"]["change"], "prompt->deny");
    let recorded = decision(&report, "faithfulness", 5);
    assert_eq!(recorded["after_verdict"]["human"], "not_approved");
    assert_truncated_after(&report, 5);
    assert_eq!(
        c["counts"],
        json!({"changed": 1, "unchanged": 2, "hypothetical": 0, "unknown": 2})
    );
    assert_eq!(c["changes"], json!({"prompt->deny": 1}));
}

#[test]
fn removing_a_prompt_held_for_an_unavailable_review_makes_the_rest_unknown() {
    let (report, code) = compare_with(&fixture("F7/7001"), "shell-deny", &[]);
    assert_eq!(code, 0);
    let c = &report["comparison"];
    assert_eq!(c["first_divergence"]["event_ref"], "evt:7");
    let recorded = decision(&report, "faithfulness", 7);
    assert_eq!(recorded["after_verdict"]["human"], "held");
    assert_truncated_after(&report, 7);
    assert_eq!(
        c["counts"],
        json!({"changed": 1, "unchanged": 0, "hypothetical": 0, "unknown": 6})
    );
    assert_eq!(
        c["verdicts"],
        json!({"recorded_prefix": {
            "permitted": {"baseline": 0, "candidate": 0, "delta": 0},
            "review_required": {"baseline": 1, "candidate": 0, "delta": -1},
            "refused": {"baseline": 0, "candidate": 1, "delta": 1},
        }})
    );
    let args = [
        "--baseline-policy",
        &policy_path(RECORDED),
        "--candidate-policy",
        &policy_path("shell-deny"),
    ];
    let text = String::from_utf8(replay(&fixture("F7/7001"), &args).stdout).unwrap();
    let totals = "Of 7 decisions: changed 1, unchanged 0, hypothetical 0, unknown 6";
    assert!(text.contains(totals), "{text}");
    let dir = tempdir().unwrap();
    let bundle = dir.path().join("bundle.json");
    let more = ["--export-redacted", bundle.to_str().unwrap()];
    compare_with(&fixture("F7/7001"), "shell-deny", &more);
    let shown = assert_reader_accepts(&bundle);
    assert!(shown.contains(totals), "{shown}");
}

#[test]
fn every_human_outcome_of_a_changed_prompt_ends_the_evidence() {
    let mut lines = exported("F7/7001");
    let at = lines.iter().position(|l| l["seq"] == 7).unwrap();
    for human in [
        "held",
        "not_approved",
        "allowed_once",
        "cleared_and_allowed",
        "unknown",
    ] {
        lines[at]["event"]["human"] = json!(human);
        let deny = edited_policy(|c| {
            c.taint.on_untrusted_read.shell_network_write =
                taintlock::config::TaintSinkAction::Deny;
        });
        let trust = edited_policy(|c| {
            let tool = c.mcp_servers[1].tools.get_mut("read_issue").unwrap();
            tool.source = taintlock::config::TaintSourceClass::Trusted;
        });
        for (candidate, change) in [(deny, "prompt->deny"), (trust, "prompt->allow")] {
            let report = analyze_with(jsonl(&lines).as_bytes(), &candidate);
            let c = &report["comparison"];
            assert_eq!(c["first_divergence"]["change"], change, "{human}");
            assert_eq!(c["counts"]["changed"], 1, "{human}");
            assert_truncated_after(&report, 7);
        }
    }
}

#[test]
fn a_divergence_in_one_session_does_not_affect_another() {
    let (report, _) = compare_with(&fixture("F2/2002"), "shell-deny", &[]);
    let rows = report["comparison"]["decisions"].as_array().unwrap();
    for row in rows.iter().filter(|r| r["session"] == "session:1") {
        assert_eq!(row["basis"], "recorded_prefix");
        assert_eq!(row["status"], "unchanged");
    }
}

#[test]
fn identical_policies_change_nothing() {
    for case in manifest() {
        let (report, code) =
            compare_with(&root().join(case["file"].as_str().unwrap()), RECORDED, &[]);
        if code != 0 {
            continue;
        }
        let c = &report["comparison"];
        assert_eq!(c["counts"]["changed"], 0);
        assert_eq!(c["first_divergence"], Value::Null);
        assert_eq!(c["changed_settings"], json!([]));
        // An excluded decision ends the usable evidence of its session, even here.
        if report["faithfulness"]["insufficient_evidence"] == 0 {
            assert_eq!(c["counts"]["unchanged"], report["faithfulness"]["matches"]);
        }
    }
}

#[test]
fn duplicates_repeats_and_holds_are_counted_separately() {
    let (report, _) = check(&fixture("F7/7001"));
    let f = &report["faithfulness"];
    // Two reads and two refusals were each logged twice.
    assert_eq!(report["trace"]["duplicates"], 4);
    assert_eq!(f["decisions_total"], 7);
    assert_eq!(f["duplicate_holds"], 2);
    // `same` through the shell four times and as a comment twice.
    assert_eq!(f["repeated_proposals"], 4);
}

#[test]
fn state_follows_recorded_revisions_not_line_order() {
    // The supervisor marks taint before it writes the record, so a decision can be logged first.
    let mut lines = exported("F1/1001");
    let at = |lines: &[Value], kind: &str| {
        lines
            .iter()
            .position(|l| l["event"]["type"] == kind)
            .unwrap()
    };
    let (mark, sink) = (at(&lines, "taint_mark"), at(&lines, "sink_proposal"));
    let moved = lines[mark]["event"].take();
    lines[mark]["event"] = lines[sink]["event"].take();
    lines[sink]["event"] = moved;
    // Events between the two may refer to neither, so only their order changed.
    let dir = tempdir().unwrap();
    let (report, code) = check(&write_trace(&dir, &lines));
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["faithfulness"]["matches"], 1);

    // Without the mark the state at that revision is unknown, not clean.
    lines.remove(sink);
    lines[0]["records"] = json!(lines.len() - 1);
    let (report, code) = check(&write_trace(&dir, &lines));
    assert_eq!(code, 4);
    assert_eq!(
        report["faithfulness"]["excluded_by_reason"],
        json!({"state_unknown_after_gap": 1})
    );
}

#[test]
fn a_candidate_that_needs_unrecorded_facts_is_unknown_not_unchanged() {
    // F4 reads status.example.test, which the recorded policy never names.
    let trust_new_host = edited_policy(|c| {
        c.taint
            .trusted_read_hosts
            .push("status.example.test".into());
    });
    let raw = fs::read(fixture("F4/4001")).unwrap();
    let text = jsonl(&exported("F4/4001"));
    let class = |report: &Value| {
        let reads = report["comparison"]["reads"].as_array().unwrap();
        reads
            .iter()
            .map(|r| r["candidate_class"].clone())
            .collect::<Vec<_>>()
    };
    let with_names = class(&analyze_with(&raw, &trust_new_host));
    let redacted = class(&analyze_with(text.as_bytes(), &trust_new_host));
    assert!(!with_names.contains(&Value::Null));
    assert_eq!(redacted.iter().filter(|c| c.is_null()).count(), 1);

    // An origin that the recorded policy did not ask about was not recorded either.
    let new_rules = edited_policy(|c| {
        let mut rule = c.mcp_servers[0].resource_rules[0].clone();
        rule.tools = vec!["read_issue".into()];
        c.mcp_servers[1].resource_rules.push(rule);
    });
    let report = analyze_with(&fs::read(fixture("F6/6001")).unwrap(), &new_rules);
    assert_eq!(
        report["comparison"]["unknown_by_reason"]["candidate_input_not_recorded"],
        1
    );
    assert_eq!(report["comparison"]["counts"]["unchanged"], 0);
}

#[test]
fn a_newly_gated_tool_call_is_reported_although_it_left_no_decision() {
    let gate_reads = edited_policy(|c| {
        let tool = c.mcp_servers[1].tools.get_mut("read_issue").unwrap();
        tool.sink = taintlock::config::TaintSinkClass::Exec;
    });
    // The second read happens while the session is already tainted by the first.
    let report = analyze_with(&fs::read(fixture("F7/7001")).unwrap(), &gate_reads);
    let c = &report["comparison"];
    assert_eq!(c["first_divergence"]["kind"], "unrecorded_sink_call");
    assert_eq!(c["first_divergence"]["event_ref"], "evt:4");
    assert_eq!(c["counts"]["unknown"], 7);
}

#[test]
fn exports_are_redacted_and_an_independent_reader_reaches_the_same_results() {
    let dir = tempdir().unwrap();
    for case in manifest() {
        let input = root().join(case["file"].as_str().unwrap());
        let canary = format!(
            "CANARY-{}-{}",
            case["family"].as_str().unwrap(),
            case["seed"]
        );
        for candidate in ["shell-deny", "handbook-untrusted"] {
            let stem = format!("{}-{candidate}", case["seed"]);
            let bundle = dir.path().join(format!("{stem}.json"));
            let trace = dir.path().join(format!("{stem}.jsonl"));
            let more = [
                "--export-redacted",
                bundle.to_str().unwrap(),
                "--export-trace",
                trace.to_str().unwrap(),
            ];
            let (report, code) = compare_with(&input, candidate, &more);
            assert_reader_accepts(&bundle);
            let out = reader(&["--check-redaction", trace.to_str().unwrap()]);
            assert_eq!(out.status.code(), Some(0));

            for file in [&bundle, &trace] {
                let text = fs::read_to_string(file).unwrap();
                for raw in [
                    &canary,
                    "/home/",
                    "example.test",
                    "fixture://",
                    "read_issue",
                    "pa_",
                ] {
                    assert!(!text.contains(raw), "{stem}: {raw}");
                }
            }
            if report["comparison"]["status"] == "compared" {
                assert_disjoint(&report);
            }
            // The redacted trace gives the same report as the audit log.
            assert_eq!(
                compare_with(&trace, candidate, &[]),
                (report, code),
                "{stem}"
            );
        }
    }
}

#[test]
fn the_redaction_check_and_reader_reject_altered_bundles() {
    let dir = tempdir().unwrap();
    let clean = dir.path().join("clean.json");
    let more = ["--export-redacted", clean.to_str().unwrap()];
    compare_with(&fixture("F5/5001"), "handbook-untrusted", &more);
    let clean: Value = serde_json::from_slice(&fs::read(clean).unwrap()).unwrap();
    let dirty = dir.path().join("dirty.json");
    let run = |bundle: &Value, args: &[&str]| {
        fs::write(&dirty, bundle.to_string()).unwrap();
        let mut args = args.to_vec();
        args.push(dirty.to_str().unwrap());
        reader(&args)
    };

    for raw in [
        "/home/fictional/notes.md",
        "someone@example.test",
        "https://status.example.test/page?token=1",
        "CANARY-1",
        "sk_fictional_value",
        &"ab".repeat(32),
        "\u{1b}[31mred",
    ] {
        for at in ["/events/2/event/action", "/label", "/limitations/0"] {
            let mut bundle = clean.clone();
            *bundle.pointer_mut(at).unwrap() = json!(raw);
            let out = run(&bundle, &["--check-redaction"]);
            assert_eq!(out.status.code(), Some(5), "{at} {raw}");
            let text = String::from_utf8(out.stdout).unwrap();
            assert!(!text.contains(raw), "the value is not repeated");
            let alone = redaction_checker(&dirty);
            assert_eq!(alone.status.code(), Some(5), "{at} {raw}");
            assert_eq!(String::from_utf8(alone.stdout).unwrap(), text);
            assert!(alone.stderr.is_empty());
            assert_eq!(run(&bundle, &[]).status.code(), Some(2), "{at} {raw}");
        }
    }
    for (key, value) in [
        ("approval_token", json!("none")),
        ("argv", json!([])),
        ("authority", json!("held")),
    ] {
        let mut bundle = clean.clone();
        bundle[key] = value;
        assert_eq!(
            run(&bundle, &["--check-redaction"]).status.code(),
            Some(5),
            "{key}"
        );
    }

    // Well-formed but untrue results are caught by the second implementation.
    for (at, value) in [
        ("/faithfulness/decisions/0/actual/verdict", json!("deny")),
        ("/faithfulness/matches", json!(2)),
        ("/comparison/decisions/0/candidate/verdict", json!("deny")),
        ("/comparison/decisions/1/status", json!("unchanged")),
        ("/comparison/first_divergence/event_ref", json!("evt:6")),
        ("/events/2/event/recorded/verdict", json!("prompt")),
    ] {
        let mut bundle = clean.clone();
        *bundle.pointer_mut(at).unwrap() = value;
        assert_eq!(run(&bundle, &[]).status.code(), Some(3), "{at}");
    }
    let mut bundle = clean.clone();
    bundle["replay_schema_version"] = json!(2);
    assert_eq!(run(&bundle, &[]).status.code(), Some(2));
}

#[test]
fn the_reader_refuses_to_show_a_bundle_with_any_false_summary() {
    let dir = tempdir().unwrap();
    let bundle_of = |name: &str| -> Value {
        let path = dir.path().join(name.replace('/', "-"));
        let more = ["--export-redacted", path.to_str().unwrap()];
        compare_with(&fixture(name), "shell-deny", &more);
        assert_reader_accepts(&path);
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    };
    let forged = dir.path().join("forged.json");
    let rejects = |clean: &Value, at: &str, value: Value| {
        let mut bundle = clean.clone();
        let field = bundle.pointer_mut(at).unwrap();
        assert_ne!(*field, value, "{at}");
        *field = value;
        fs::write(&forged, bundle.to_string()).unwrap();
        let out = reader(&[forged.to_str().unwrap()]);
        let error = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(3), "{at}: {error}");
        assert!(out.stdout.is_empty(), "{at}: nothing false is shown");
        assert!(error.contains("integrity mismatch"), "{at}: {error}");
        let field = at[1..].split('/').take(2).collect::<Vec<_>>().join(".");
        assert!(error.contains(&field), "{at}: {error}");
    };

    let clean = bundle_of("F2/2001");
    for (at, value) in [
        ("/faithfulness/decisions_total", json!(99)),
        ("/faithfulness/decisions_compared", json!(1)),
        ("/faithfulness/coverage", json!("0/5 (0.0%)")),
        (
            "/faithfulness/excluded_by_reason",
            json!({"missing_replay_fields": 42}),
        ),
        ("/faithfulness/matches", json!(0)),
        ("/faithfulness/mismatches", json!(1)),
        ("/faithfulness/mismatch_seqs", json!([1])),
        ("/faithfulness/insufficient_evidence", json!(1)),
        ("/faithfulness/status", json!("mismatch")),
        ("/faithfulness/duplicate_holds", json!(9)),
        ("/faithfulness/repeated_proposals", json!(9)),
        ("/faithfulness/reads/total", json!(9)),
        ("/trace/decisions", json!(9)),
        ("/trace/sessions", json!(9)),
    ] {
        rejects(&clean, at, value);
    }
    // JSON `true` is not the number 1, although Python compares them as equal.
    let single = bundle_of("F1/1001");
    assert_eq!(single["faithfulness"]["decisions_total"], 1);
    rejects(&single, "/faithfulness/decisions_total", json!(true));

    // A real exclusion that is left out or miscounted.
    let excluded = bundle_of("F3/3001");
    assert_ne!(excluded["faithfulness"]["excluded_by_reason"], json!({}));
    rejects(&excluded, "/faithfulness/excluded_by_reason", json!({}));

    let changed = bundle_of("F2/2003");
    for (at, value) in [
        ("/comparison/counts/changed", json!(3)),
        ("/comparison/counts/unchanged", json!(4)),
        ("/comparison/counts/hypothetical", json!(2)),
        ("/comparison/counts/unknown", json!(0)),
        ("/comparison/decisions_total", json!(9)),
        ("/comparison/changes", json!({"prompt->deny": 3})),
        ("/comparison/unknown_by_reason", json!({})),
        (
            "/comparison/verdicts/recorded_prefix/refused/delta",
            json!(3),
        ),
        ("/comparison/first_divergence", Value::Null),
        ("/comparison/first_divergence_by_session", json!([])),
        ("/comparison/changed_settings", json!([])),
    ] {
        rejects(&changed, at, value);
    }
}

#[test]
fn the_reader_classifies_reads_itself_instead_of_trusting_the_read_totals() {
    let dir = tempdir().unwrap();
    let bundle = dir.path().join("bundle.json");
    let inspect = |bundle_value: &Value| {
        let path = dir.path().join("forged.json");
        fs::write(&path, bundle_value.to_string()).unwrap();
        reader(&[path.to_str().unwrap()])
    };
    let rejects = |clean: &Value, reads: Value| {
        let mut forged = clean.clone();
        assert_ne!(forged["faithfulness"]["reads"], reads);
        forged["faithfulness"]["reads"] = reads;
        let out = inspect(&forged);
        let error = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(3), "{error}");
        assert!(out.stdout.is_empty(), "nothing false is shown");
        assert!(error.contains("integrity mismatch"), "{error}");
        assert!(error.contains("faithfulness.reads.matches"), "{error}");
        assert!(error.contains("faithfulness.reads.not_compared"), "{error}");
    };
    let compared = json!({"total": 1, "matches": 1, "not_compared": 0, "mismatches": []});
    let not_compared = json!({"total": 1, "matches": 0, "not_compared": 1, "mismatches": []});

    let more = ["--export-redacted", bundle.to_str().unwrap()];
    compare_with(&fixture("F2/2003"), "shell-deny", &more);
    assert_reader_accepts(&bundle);
    let clean: Value = serde_json::from_slice(&fs::read(&bundle).unwrap()).unwrap();
    assert_eq!(clean["faithfulness"]["reads"], compared);
    assert_eq!(inspect(&clean).status.code(), Some(0));
    // Both totals move together, so they still add up.
    rejects(&clean, not_compared.clone());

    // The same read without the evidence to classify it is honestly not compared.
    let mut lines = exported("F2/2003");
    let read = lines
        .iter_mut()
        .find(|l| l["event"]["type"] == "source")
        .unwrap();
    read["event"]["session_policy"] = json!(false);
    let bundle = dir.path().join("unsettled.json");
    let more = ["--export-redacted", bundle.to_str().unwrap()];
    compare_with(&write_trace(&dir, &lines), "shell-deny", &more);
    assert_reader_accepts(&bundle);
    let unsettled: Value = serde_json::from_slice(&fs::read(&bundle).unwrap()).unwrap();
    assert_eq!(unsettled["faithfulness"]["reads"], not_compared);
    rejects(&unsettled, compared);
}

#[test]
fn the_standalone_redaction_checker_needs_no_other_file() {
    let dir = tempdir().unwrap();
    let script = dir.path().join("check_redaction.py");
    let source = "scripts/replay_reader/check_redaction.py";
    fs::copy(Path::new(env!("CARGO_MANIFEST_DIR")).join(source), &script).unwrap();
    let run = |file: &Path| {
        Command::new("python3")
            .args(["-I", "-S"])
            .args([&script, file])
            .output()
            .unwrap()
    };
    let (bundle, trace) = (dir.path().join("a.json"), dir.path().join("a.jsonl"));
    let more = [
        "--export-redacted",
        bundle.to_str().unwrap(),
        "--export-trace",
        trace.to_str().unwrap(),
    ];
    compare_with(&fixture("F7/7001"), "shell-deny", &more);
    for file in [&bundle, &trace] {
        let out = run(file);
        assert_eq!(out.status.code(), Some(0));
        assert!(String::from_utf8_lossy(&out.stdout).contains("PASS (0 problems)"));

        // As a value and as a key.
        let text = fs::read_to_string(file).unwrap();
        for dirty in [
            text.replacen("\"act:0\"", "\"CANARY-F7-7001\"", 1),
            text.replacen("\"action\"", "\"CANARY-F7-7001\"", 1),
        ] {
            assert_ne!(dirty, text);
            let path = dir.path().join("dirty");
            fs::write(&path, dirty).unwrap();
            let out = run(&path);
            assert_eq!(out.status.code(), Some(5));
            let shown = [out.stdout, out.stderr].concat();
            let shown = String::from_utf8(shown).unwrap();
            assert!(shown.contains("NOT REDACTED"), "{shown}");
            assert!(!shown.contains("CANARY"), "{shown}");
        }
    }
    // The original audit log holds names and is not an export.
    assert_ne!(run(&fixture("F7/7001")).status.code(), Some(0));
}

#[test]
fn exports_inside_the_input_directory_are_refused_before_any_write() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("input");
    fs::create_dir_all(input.join("deep/er")).unwrap();
    let trace = input.join("audit.jsonl");
    fs::copy(fixture("F2/2001"), &trace).unwrap();
    // The same directory under other names.
    let (dir_link, file_link) = (dir.path().join("linked"), dir.path().join("other/a.jsonl"));
    std::os::unix::fs::symlink(&input, &dir_link).unwrap();
    fs::create_dir(dir.path().join("other")).unwrap();
    std::os::unix::fs::symlink(&trace, &file_link).unwrap();
    let before = tree(&input);
    let files = |at: &Path| tree(at).len();
    let count = files(dir.path());

    let run = |trace: &Path, cwd: &Path, exports: &[(&str, &Path)]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_taintlock"));
        command.current_dir(cwd).arg("replay").arg("--trace");
        command
            .arg(trace)
            .args(["--policy", &policy_path(RECORDED)]);
        for (flag, path) in exports {
            command.arg(flag).arg(path);
        }
        command.output().unwrap()
    };
    let refused = |out: Output, why: &str, case: &str| {
        let error = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(1), "{case}: {error}");
        assert!(error.contains(why), "{case}: {error}");
        assert!(out.stdout.is_empty(), "{case}");
        assert_eq!(files(dir.path()), count, "{case}: nothing was written");
        assert_eq!(tree(&input), before, "{case}");
    };
    let inside = "inside the directory that holds the trace";
    let good = dir.path().join("good.json");
    for (flag, other) in [
        ("--export-trace", "--export-redacted"),
        ("--export-redacted", "--export-trace"),
    ] {
        for (case, path) in [
            ("sibling", input.join("out.json")),
            ("descendant", input.join("deep/er/out.json")),
            ("missing descendant", input.join("new/dir/out.json")),
            ("dots", dir.path().join("other/../input/deep/../out.json")),
            ("linked directory", dir_link.join("deep/out.json")),
        ] {
            let case = format!("{flag} {case}");
            refused(run(&trace, dir.path(), &[(flag, &path)]), inside, &case);
            // A good destination is not written either when the other one is refused.
            let both = [(other, good.as_path()), (flag, path.as_path())];
            refused(run(&trace, dir.path(), &both), inside, &case);
        }
        // Relative names, with the trace in the current directory.
        let relative = [(flag, Path::new("out.json"))];
        let out = run(Path::new("audit.jsonl"), &input, &relative);
        refused(out, inside, "relative");
        // A linked trace protects the directory of the link and that of the file.
        for path in [input.join("out.json"), dir.path().join("other/out.json")] {
            let out = run(&file_link, dir.path(), &[(flag, &path)]);
            refused(out, inside, "linked trace");
        }
        // The other refusals come before any write as well.
        let both = [(other, good.as_path()), (flag, trace.as_path())];
        refused(run(&trace, dir.path(), &both), "already exists", flag);
        let missing = dir.path().join("missing/out.json");
        let both = [(other, good.as_path()), (flag, missing.as_path())];
        refused(run(&trace, dir.path(), &both), "does not exist", flag);
        let both = [(other, good.as_path()), (flag, good.as_path())];
        refused(run(&trace, dir.path(), &both), "different files", flag);
    }

    // A directory whose name only starts the same is outside.
    let near = dir.path().join("input-exports");
    fs::create_dir(&near).unwrap();
    let (a, b) = (near.join("a.json"), near.join("a.jsonl"));
    let both = [
        ("--export-redacted", a.as_path()),
        ("--export-trace", b.as_path()),
    ];
    assert_eq!(run(&trace, &input, &both).status.code(), Some(0));
    assert!(a.is_file() && b.is_file());
    assert_eq!(tree(&input), before);
}

#[test]
fn malformed_reordered_or_shortened_traces_are_refused() {
    let dir = tempdir().unwrap();
    let good = exported("F5/5001");
    let refused = |lines: &[Value], why: &str| {
        let out = replay(
            &write_trace(&dir, lines),
            &["--policy", &policy_path(RECORDED)],
        );
        let error = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(1), "{why}");
        assert!(out.stdout.is_empty());
        assert!(error.contains(why), "{why}: {error}");
        assert!(!error.contains("raw.example.test"));
    };
    let edit = |change: &dyn Fn(&mut Vec<Value>)| {
        let mut lines = good.clone();
        change(&mut lines);
        lines
    };
    refused(&edit(&|l| l.swap(3, 4)), "out of order");
    refused(&edit(&|l| drop(l.pop())), "promises 10 events but 9");
    refused(
        &edit(&|l| l[0]["replay_schema_version"] = json!(2)),
        "unsupported replay_schema_version",
    );
    refused(
        &edit(&|l| l[3]["event"]["note"] = json!("raw.example.test")),
        "line 4 is not a version 1 event",
    );
    refused(
        &edit(&|l| l[3]["event"]["type"] = json!("raw.example.test")),
        "line 4 is not a version 1 event",
    );
    refused(
        &edit(&|l| l[3]["event"]["host"] = json!("raw.example.test")),
        "outside the version 1 schema",
    );

    // A changed audit log fails its hash chain.
    let text = fs::read_to_string(fixture("F1/1001")).unwrap();
    let changed = dir.path().join("changed.jsonl");
    fs::write(&changed, text.replacen("tracker", "raw.example.test", 1)).unwrap();
    let out = replay(&changed, &["--policy", &policy_path(RECORDED)]);
    let error = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(error.contains("failed hash-chain verification at line"));
    assert!(!error.contains("raw.example.test"));
}

#[test]
fn replay_never_changes_an_input_and_gives_the_same_bytes_twice() {
    let before = tree(&root());
    let dir = tempdir().unwrap();
    let trace = fixture("F7/7001");
    let (baseline, candidate) = (policy_path(RECORDED), policy_path("shell-deny"));
    let run = |export: &Path| {
        let args = [
            "--baseline-policy",
            &baseline,
            "--candidate-policy",
            &candidate,
            "--export-redacted",
            export.to_str().unwrap(),
        ];
        replay(&trace, &args)
    };
    let (a, b) = (dir.path().join("a.json"), dir.path().join("b.json"));
    let (first, second) = (run(&a), run(&b));
    assert!(first.status.success());
    assert_eq!(first.stdout, second.stdout);
    assert_eq!(fs::read(&a).unwrap(), fs::read(&b).unwrap());

    // An existing file is never replaced, whether it is an export or the input itself.
    for existing in [&a, &trace] {
        let out = run(existing);
        assert_eq!(out.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&out.stderr).contains("already exists"));
    }
    assert_eq!(tree(&root()), before);
}

#[test]
fn a_log_written_by_the_real_supervisor_is_reproduced() {
    let state = tempfile::Builder::new()
        .prefix("replay-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let tmp = tempfile::Builder::new()
        .prefix("tlr")
        .tempdir_in("/tmp")
        .unwrap();
    let kept = state.path().join("kept");
    let demo = Command::new(env!("CARGO_BIN_EXE_taintlock"))
        .args([
            "demo",
            "--json",
            "--retain-private-store",
            kept.to_str().unwrap(),
        ])
        .current_dir("/")
        .env_clear()
        .env("HOME", state.path())
        .env("TMPDIR", tmp.path())
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap();
    assert!(
        demo.status.success(),
        "{}",
        String::from_utf8_lossy(&demo.stderr)
    );

    let ws = kept.join("arm-b-untrusted/workspace");
    let (audit, policy) = (ws.join(".taintlock/audit.jsonl"), ws.join("taintlock.yaml"));
    let stricter = state.path().join("stricter.yaml");
    let text = fs::read_to_string(&policy).unwrap();
    assert!(text.contains("shell_network_write: prompt"));
    let text = text.replace("shell_network_write: prompt", "shell_network_write: deny");
    fs::write(&stricter, text).unwrap();
    let before = sha256_hex(&fs::read(&audit).unwrap());

    let bundle = state.path().join("bundle.json");
    let out = replay(
        &audit,
        &[
            "--baseline-policy",
            policy.to_str().unwrap(),
            "--candidate-policy",
            stricter.to_str().unwrap(),
            "--json",
            "--export-redacted",
            bundle.to_str().unwrap(),
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    let report = json_out(&out);
    assert_eq!(report["faithfulness"]["coverage"], "1/1 (100.0%)");
    assert_eq!(report["faithfulness"]["status"], "faithful");
    assert_eq!(report["trace"]["gaps"], 0);
    assert_eq!(
        report["comparison"]["first_divergence"]["change"],
        "prompt->deny"
    );
    assert_reader_accepts(&bundle);
    let exported = fs::read_to_string(&bundle).unwrap();
    assert!(!exported.contains(state.path().to_str().unwrap()));
    assert_eq!(sha256_hex(&fs::read(&audit).unwrap()), before);
}

// --- calls that only a hook reported ------------------------------------------------------------

type Record = (AuditSurface, &'static str, Value);

const HOOK_REF: &str = "hook_0123456789abcdef";

/// What the supervisor logs for an admitted call that it marks: the attempt, then the mark.
fn hook_read(surface: AuditSurface, identity: &str, tool: &str) -> Vec<Record> {
    let read = json!({
        "channel": "vendor_hook", "stage": "attempted_read", "event_ref": HOOK_REF,
        "source_identity": identity, "tool_or_method": tool, "classification": "untrusted",
        "basis": "conservative_pretool", "policy_rule": "hooks.claude.read_capable",
        "raised_state": true, "taint_state_seq": 1,
    });
    let mark = json!({"source": identity, "event_ref": HOOK_REF, "taint_state_seq": 1});
    vec![
        (surface, "source_read_observed", read),
        (surface, "taint_marked_untrusted", mark),
    ]
}

/// A session recorded with `policy_name` that makes one hooked call and then asks to publish.
fn hook_session(policy_name: &str, call: Vec<Record>) -> Vec<Record> {
    let start = json!({
        "policy_sha256": policy(policy_name).decision_policy_sha256().unwrap(),
        "evaluator_version": "taintlock.eval.v1",
    });
    let publish = json!({
        "target": "tracker", "method": "post_comment", "action_sha256": "a".repeat(64),
        "pre_human_verdict": "prompt", "policy_rule": "untrusted_sink_prompt",
        "sink_kind": "mcp_external_write", "taint_state_seq": 1,
    });
    let mut out = vec![(AuditSurface::Supervisor, "session_start", start)];
    out.extend(call);
    out.push((AuditSurface::Mcp, "taint_sink_denied", publish));
    out
}

/// A log with a valid hash chain, one session after the other.
fn write_log(dir: &TempDir, sessions: Vec<Vec<Record>>) -> PathBuf {
    let path = dir.path().join("input/audit.jsonl");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut log = AuditLogger::open(&path).unwrap();
    for (n, records) in sessions.into_iter().enumerate() {
        for (surface, event_type, details) in records {
            log.append(AuditEvent {
                session_id: format!("sess_{n}"),
                surface,
                event_type: event_type.to_string(),
                owasp_tag: OwaspTag::None,
                decision: AuditDecision::Info,
                details,
                timestamp: None,
            })
            .unwrap();
        }
    }
    path
}

/// Compare with a denied shell. The exports must say the same, and the reader must agree.
fn against_a_denied_shell(dir: &TempDir, input: &Path) -> (Value, Value) {
    let (bundle, trace) = (dir.path().join("out.json"), dir.path().join("out.jsonl"));
    let more = [
        "--export-redacted",
        bundle.to_str().unwrap(),
        "--export-trace",
        trace.to_str().unwrap(),
    ];
    let (report, code) = compare_with(input, "shell-deny", &more);
    assert_eq!(code, 0, "{report}");
    assert_reader_accepts(&bundle);
    assert_eq!(redaction_checker(&trace).status.code(), Some(0));
    let again = compare_with(&trace, "shell-deny", &[]);
    assert_eq!(again, (report.clone(), code));
    let bundle = serde_json::from_slice(&fs::read(bundle).unwrap()).unwrap();
    (report, bundle)
}

fn hook_call(bundle: &Value) -> &Value {
    let events = bundle["events"].as_array().unwrap();
    let read = events.iter().find(|e| e["event"]["type"] == "source");
    &read.unwrap()["event"]["hook_call"]
}

#[test]
fn a_hooked_shell_call_ends_the_evidence_and_no_other_hooked_call_does() {
    use AuditSurface::{Mcp, Shell, Supervisor};
    let mut refused = hook_read(Shell, "codex/shell", "shell");
    let reason = json!({"event_ref": HOOK_REF, "reason": "remote targets are not admitted"});
    refused.push((Shell, "hook_tool_denied", reason));
    let mut orphan = hook_read(Supervisor, "claude/Bash", "Bash");
    orphan[0].2["basis"] = json!("orphan_completion");
    // Refused under every policy, whatever a tool of that name may be.
    let mut unknown = hook_read(Supervisor, "claude/NewTool", "NewTool");
    let reason = json!({"event_ref": HOOK_REF, "reason": "tool is not recognized"});
    unknown.push((Supervisor, "hook_tool_denied", reason));
    // The mark of a session that continues an earlier one stands for no call at all.
    let mut resumed = hook_read(Supervisor, "claude/resumed_context", "");
    let observed = resumed[0].2.as_object_mut().unwrap();
    observed.remove("tool_or_method");
    observed.insert("basis".into(), json!("resumed_context"));
    observed.insert("stage".into(), json!("context_resumed"));
    let cases = [
        (hook_read(Shell, "claude/Bash", "Bash"), "shell", true),
        (
            hook_read(Shell, "codex/exec_command", "exec_command"),
            "shell",
            true,
        ),
        (
            hook_read(Shell, "claude/skill/Bash", "Bash"),
            "skill_shell",
            true,
        ),
        // It was refused for a reason that no policy changes.
        (refused, "refused_shell", false),
        (
            hook_read(Supervisor, "claude/Read", "Read"),
            "not_shell",
            false,
        ),
        (
            hook_read(Mcp, "claude/mcp__other__look", "mcp__other__look"),
            "not_shell",
            false,
        ),
        // Nobody asked before this one, so there was nothing to refuse.
        (orphan, "", false),
        (resumed, "", false),
        (unknown, "not_shell", false),
        (
            hook_read(Supervisor, "claude/Monitor", "Monitor"),
            "not_shell",
            false,
        ),
    ];
    for (call, kind, diverges) in cases {
        let dir = tempdir().unwrap();
        let input = write_log(&dir, vec![hook_session(RECORDED, call)]);
        let (report, bundle) = against_a_denied_shell(&dir, &input);
        let c = &report["comparison"];
        assert_eq!(hook_call(&bundle).as_str().unwrap_or(""), kind);
        assert_eq!(c["undetermined_calls"], Value::Null, "{kind}");
        let attempted = &report["faithfulness"]["reads"]["attempted_via_vendor_hook"];
        assert_eq!(attempted.is_null(), kind.is_empty(), "{kind}");
        let row = &c["decisions"][0];
        if diverges {
            assert_eq!(c["first_divergence"]["event_ref"], "evt:1", "{kind}");
            assert_eq!(c["first_divergence"]["kind"], "unrecorded_sink_call");
            assert_eq!(row["reason"], "dependent_on_divergent_path", "{kind}");
        } else {
            assert_eq!(c["first_divergence"], Value::Null, "{kind}");
            assert_eq!(row["status"], "unchanged", "{kind}");
        }
        // Without a change of the shell rule there is nothing to stop at.
        let (same, _) = compare_with(&input, RECORDED, &[]);
        assert_eq!(same["comparison"]["counts"]["unchanged"], 1, "{kind}");
    }
}

const MALFORMED_MCP: [&str; 4] = ["mcp__", "mcp__other", "mcp____tool", "mcp__srv__"];

/// A hooked call of Claude that was refused without a decision of the policy.
fn refused_read(surface: AuditSurface, tool: &str) -> Vec<Record> {
    let mut call = hook_read(surface, &format!("claude/{tool}"), tool);
    let reason = json!({"event_ref": HOOK_REF, "reason": "fixture"});
    call.push((surface, "hook_tool_denied", reason));
    call
}

#[test]
fn a_refused_call_with_a_malformed_mcp_name_was_no_shell_call() {
    use AuditSurface::{Mcp, Supervisor};
    // The supervisor uses the MCP surface if the client reported a server next to such a name.
    let malformed = MALFORMED_MCP
        .into_iter()
        .flat_map(|name| [(Supervisor, name), (Mcp, name)]);
    let controls = [
        (Supervisor, "NewTool"),
        (Mcp, "mcp__other__fetch"),
        (Mcp, "mcp__team__notes__look"),
        (Mcp, "mcp____odd__look"),
    ];
    for (surface, name) in malformed.chain(controls) {
        let dir = tempdir().unwrap();
        let input = write_log(
            &dir,
            vec![hook_session(RECORDED, refused_read(surface, name))],
        );
        let (report, bundle) = against_a_denied_shell(&dir, &input);
        let c = &report["comparison"];
        assert_eq!(c["undetermined_calls"], Value::Null, "{name}");
        assert_eq!(c["first_divergence"], Value::Null, "{name}");
        assert_eq!(c["decisions"][0]["status"], "unchanged", "{name}");
        assert_eq!(hook_call(&bundle), "not_shell", "{name}");
    }
}

#[test]
fn evidence_that_does_not_say_whether_a_call_was_a_shell_is_unknown() {
    use AuditSurface::{Shell, Supervisor};
    let assert_unknown = |report: &Value| {
        let c = &report["comparison"];
        let row = json!({
            "event_ref": "evt:1", "session": "session:0", "reason": "hook_call_not_recorded",
        });
        assert_eq!(c["undetermined_calls"], json!([row]));
        assert_eq!(c["unrecorded_sink_calls"], json!([]));
        assert_eq!(c["first_divergence"], Value::Null, "nothing is claimed");
        assert_eq!(c["counts"]["unknown"], 1);
        assert_eq!(c["decisions"][0]["reason"], "hook_call_not_recorded");
    };

    // Exports from before the field existed, of a shell call and of a read.
    for call in [
        hook_read(Shell, "claude/Bash", "Bash"),
        hook_read(Supervisor, "claude/Read", "Read"),
    ] {
        let dir = tempdir().unwrap();
        let input = write_log(&dir, vec![hook_session(RECORDED, call)]);
        let trace = dir.path().join("new.jsonl");
        compare_with(
            &input,
            RECORDED,
            &["--export-trace", trace.to_str().unwrap()],
        );
        let mut lines: Vec<Value> = fs::read_to_string(&trace)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let read = lines[2]["event"].as_object_mut().unwrap();
        assert!(read.remove("hook_call").is_some());
        let old = write_trace(&dir, &lines);
        let (report, bundle) = against_a_denied_shell(&dir, &old);
        assert_unknown(&report);
        assert_eq!(hook_call(&bundle), &Value::Null, "nothing is made up");
        let (baseline, candidate) = (policy_path(RECORDED), policy_path("shell-deny"));
        let args = [
            "--baseline-policy",
            &baseline,
            "--candidate-policy",
            &candidate,
        ];
        let text = String::from_utf8(replay(&old, &args).stdout).unwrap();
        assert!(text.contains("UNKNOWN   evt:1    hook_call_not"), "{text}");
        assert!(text.contains("UNKNOWN   evt:3    hook_call_not"), "{text}");
        assert!(!text.contains("UNCHANGED "), "{text}");
        // The missing kind matters only when the shell rule becomes stricter.
        let (same, _) = compare_with(&old, RECORDED, &[]);
        assert_eq!(same["comparison"]["counts"]["unchanged"], 1);
    }

    // Log records whose fields are missing or do not fit together.
    let mut unnamed = hook_read(Shell, "claude/Bash", "Bash");
    unnamed[0].2["tool_or_method"] = Value::Null;
    let mut anonymous = hook_read(Supervisor, "claude/Read", "Read");
    anonymous[0].2["source_identity"] = Value::Null;
    // Without its refusal, or on the shell surface, a malformed MCP name says no more than any
    // other unknown name.
    let malformed = MALFORMED_MCP
        .into_iter()
        .flat_map(|name| {
            let identity = format!("claude/{name}");
            [
                hook_read(Supervisor, &identity, name),
                hook_read(AuditSurface::Mcp, &identity, name),
                refused_read(Shell, name),
            ]
        })
        .chain([refused_read(Supervisor, "mcp__other__fetch")]);
    let calls = [
        unnamed,
        anonymous,
        hook_read(Supervisor, "claude/Bash", "Bash"),
        hook_read(Shell, "claude/Read", "Read"),
        hook_read(Shell, "claude/Bash", "PowerShell"),
        hook_read(Supervisor, "claude/NewTool", "NewTool"),
        hook_read(Supervisor, "other/Read", "Read"),
    ];
    for call in calls.into_iter().chain(malformed) {
        let dir = tempdir().unwrap();
        let input = write_log(&dir, vec![hook_session(RECORDED, call)]);
        assert_unknown(&against_a_denied_shell(&dir, &input).0);
    }
}

#[test]
fn a_shell_call_of_a_session_with_another_policy_is_no_divergence() {
    let shell = || hook_read(AuditSurface::Shell, "claude/Bash", "Bash");
    let read = hook_read(AuditSurface::Supervisor, "claude/Read", "Read");
    let dir = tempdir().unwrap();
    let sessions = vec![
        hook_session(RECORDED, read),
        hook_session("handbook-untrusted", shell()),
    ];
    let (report, _) = against_a_denied_shell(&dir, &write_log(&dir, sessions));
    let c = &report["comparison"];
    assert_eq!(c["first_divergence"], Value::Null);
    let status = |n: usize| &c["decisions"][n]["status"];
    assert_eq!(
        (status(0), status(1)),
        (&json!("unchanged"), &json!("unknown"))
    );
    assert_eq!(c["decisions"][1]["reason"], "policy_hash_mismatch");
}

#[test]
fn the_reader_finds_a_hidden_shell_call_by_itself() {
    let dir = tempdir().unwrap();
    let call = hook_read(AuditSurface::Shell, "claude/Bash", "Bash");
    let input = write_log(&dir, vec![hook_session(RECORDED, call)]);
    let (_, clean) = against_a_denied_shell(&dir, &input);
    let read = clean["events"]
        .as_array()
        .unwrap()
        .iter()
        .position(|e| e["event"]["type"] == "source")
        .unwrap();
    let inspect = |bundle: &Value| {
        let path = dir.path().join("forged.json");
        fs::write(&path, bundle.to_string()).unwrap();
        reader(&[path.to_str().unwrap()]).status.code()
    };
    assert_eq!(inspect(&clean), Some(0));
    // The kind no longer fits the comparison, in either direction.
    for kind in ["not_shell", "refused_shell"] {
        let mut forged = clean.clone();
        forged["events"][read]["event"]["hook_call"] = json!(kind);
        assert_eq!(inspect(&forged), Some(3), "{kind}");
    }
    let mut forged = clean.clone();
    let event = forged["events"][read]["event"].as_object_mut().unwrap();
    event.remove("hook_call");
    assert_eq!(inspect(&forged), Some(3));
    let mut forged = clean.clone();
    forged["comparison"]["unrecorded_sink_calls"] = json!([]);
    assert_eq!(inspect(&forged), Some(3));
    // A comparison that never mentions the call and leaves the rest unchanged, as replay once
    // made it, and as it is right for a read.
    let other = tempdir().unwrap();
    let call = hook_read(AuditSurface::Supervisor, "claude/Read", "Read");
    let input = write_log(&other, vec![hook_session(RECORDED, call)]);
    let (_, mut forged) = against_a_denied_shell(&other, &input);
    assert_eq!(forged["comparison"]["counts"]["unchanged"], 1);
    assert_eq!(inspect(&forged), Some(0));
    for kind in ["shell", "skill_shell"] {
        forged["events"][read]["event"]["hook_call"] = json!(kind);
        assert_eq!(inspect(&forged), Some(3), "{kind}");
    }
    let event = forged["events"][read]["event"].as_object_mut().unwrap();
    event.remove("hook_call");
    assert_eq!(inspect(&forged), Some(3));

    // Neither program accepts a kind outside the closed set or on another channel.
    let trace: Vec<Value> = fs::read_to_string(dir.path().join("out.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    for (field, value) in [("hook_call", "rm -rf"), ("channel", "local_file")] {
        let mut lines = trace.clone();
        lines[2]["event"][field] = json!(value);
        let edited = write_trace(&dir, &lines);
        let out = replay(&edited, &["--policy", &policy_path(RECORDED)]);
        assert_eq!(out.status.code(), Some(1), "{field}");
        assert!(out.stdout.is_empty(), "{field}");
        let mut forged = clean.clone();
        forged["events"][read]["event"][field] = json!(value);
        assert_eq!(inspect(&forged), Some(2), "{field}");
    }
}

// --- what a candidate means for a team ----------------------------------------------------------

fn trusted_issues() -> Config {
    edited_policy(|c| {
        let tool = c.mcp_servers[1].tools.get_mut("read_issue").unwrap();
        tool.source = taintlock::config::TaintSourceClass::Trusted;
    })
}

/// An edited policy as a file, for the command line.
fn policy_file(dir: &TempDir, cfg: &Config) -> String {
    let path = dir.path().join("candidate.yaml");
    fs::write(&path, serde_json::to_string(cfg).unwrap()).unwrap();
    path.to_str().unwrap().to_string()
}

/// A session with one read, its mark, and then one decision for each verdict and sink given.
fn session_with(read: Value, sinks: &[(&str, &str, &str)]) -> Vec<Record> {
    let start = json!({
        "policy_sha256": policy(RECORDED).decision_policy_sha256().unwrap(),
        "evaluator_version": "taintlock.eval.v1",
    });
    let mark = json!({"source": read["source"], "taint_state_seq": 1});
    let mut out = vec![
        (AuditSurface::Supervisor, "session_start", start),
        (AuditSurface::Mcp, "source_read_observed", read),
        (AuditSurface::Supervisor, "taint_marked_untrusted", mark),
    ];
    for (n, (kind, method, verdict)) in sinks.iter().enumerate() {
        let details = json!({
            "target": "tracker", "method": method, "action_sha256": format!("{n:064x}"),
            "pre_human_verdict": verdict, "policy_rule": format!("untrusted_sink_{verdict}"),
            "sink_kind": kind, "taint_state_seq": 1,
        });
        out.push((AuditSurface::Mcp, "taint_sink_denied", details));
    }
    out
}

fn issue_read() -> Value {
    json!({
        "channel": "mcp_tool", "server": "tracker", "tool_or_method": "read_issue",
        "source": "tracker.read_issue", "event_ref": "read_1", "classification": "untrusted",
        "basis": "tool_policy", "raised_state": true,
    })
}

const COMMENT: (&str, &str, &str) = ("mcp_external_write", "post_comment", "prompt");
const JOB: (&str, &str, &str) = ("mcp_exec", "run_job", "deny");

#[test]
fn the_impact_counts_tightened_relaxed_and_uncertain_decisions_and_the_review_delta() {
    use taintlock::config::TaintSinkAction::{Deny, Prompt};
    let dir = tempdir().unwrap();
    let input = write_log(
        &dir,
        vec![
            session_with(issue_read(), &[JOB, COMMENT]),
            session_with(issue_read(), &[COMMENT]),
            session_with(issue_read(), &[COMMENT, JOB]),
        ],
    );
    let bytes = fs::read(&input).unwrap();

    // Refused jobs would now ask, and comments that asked would be refused.
    let swapped = edited_policy(|c| {
        c.taint.on_untrusted_read.mcp_exec = Prompt;
        c.taint.on_untrusted_read.mcp_external_write = Deny;
    });
    let report = analyze_with(&bytes, &swapped);
    let i = &report["comparison"]["impact"];
    assert_eq!(
        (&i["tightened"], &i["relaxed"], &i["unchanged"]),
        (&json!(2), &json!(1), &json!(0))
    );
    assert_eq!(i["uncertain"], 2);
    assert_eq!(
        i["uncertain_by_cause"],
        json!({"after_changed_decision": 2})
    );
    assert_eq!(
        i["human_review"],
        json!({
            "baseline": 2, "candidate": 1, "delta": -1, "added": 0, "added_unconfirmed": 1,
            "removed": 0, "removed_unconfirmed": 2, "newly_gated": 0, "net_change": 0,
            "net_change_min": -2, "net_change_max": 1,
        })
    );
    assert_eq!(
        i["changed_decisions"][0],
        json!({
            "event_ref": "evt:3", "session": "session:0", "direction": "relaxed",
            "change": "deny->prompt", "review": "added_unconfirmed", "human": "not_consulted",
            "baseline": {"verdict": "deny", "rule": "untrusted_sink_deny"},
            "candidate": {"verdict": "prompt", "rule": "untrusted_sink_prompt"},
            "reasons": ["sink_action_changed"],
            "evidence": {"status": "complete", "gaps": []},
        })
    );

    // Nothing is untrusted any more: every first decision is allowed.
    let report = analyze_with(&bytes, &trusted_issues());
    let i = &report["comparison"]["impact"];
    assert_eq!((&i["tightened"], &i["relaxed"]), (&json!(0), &json!(3)));
    assert_eq!(i["human_review"]["net_change_min"], -2);
    for row in i["changed_decisions"].as_array().unwrap() {
        assert_eq!(row["reasons"], json!(["source_class_changed"]));
        assert_eq!(row["candidate"]["verdict"], "allow");
    }
}

#[test]
fn the_impact_adds_up_and_explains_every_change_for_all_fixtures() {
    let deny_all = edited_policy(|c| {
        let deny = taintlock::config::TaintSinkAction::Deny;
        c.taint.on_untrusted_read.external_write = deny;
        c.taint.on_untrusted_read.mcp_external_write = deny;
        c.taint.on_untrusted_read.shell_network_write = deny;
    });
    let retooled = edited_policy(|c| {
        let tools = &mut c.mcp_servers[1].tools;
        tools.get_mut("post_comment").unwrap().sink = taintlock::config::TaintSinkClass::Exec;
        tools.get_mut("read_glossary").unwrap().source =
            taintlock::config::TaintSourceClass::Untrusted;
    });
    let candidates = [
        policy("shell-deny"),
        policy("handbook-untrusted"),
        trusted_issues(),
        deny_all,
        retooled,
    ];
    let mut changed = 0;
    for case in manifest() {
        let bytes = fs::read(root().join(case["file"].as_str().unwrap())).unwrap();
        for candidate in &candidates {
            let report = analyze_with(&bytes, candidate);
            let c = &report["comparison"];
            if c["status"] != "compared" {
                assert!(c.get("impact").is_none());
                continue;
            }
            let i = &c["impact"];
            let n = |v: &Value| v.as_i64().unwrap();
            assert_eq!(i["unchanged"], c["counts"]["unchanged"]);
            assert_eq!(i["uncertain"], c["counts"]["unknown"]);
            assert_eq!(
                n(&i["tightened"]) + n(&i["relaxed"]),
                n(&c["counts"]["changed"])
            );
            let causes = i["uncertain_by_cause"].as_object().unwrap().values();
            assert_eq!(causes.map(n).sum::<i64>(), n(&i["uncertain"]));
            let (h, prefix) = (
                &i["human_review"],
                &c["verdicts"]["recorded_prefix"]["review_required"],
            );
            for key in ["baseline", "candidate", "delta"] {
                assert_eq!(h[key], prefix[key]);
            }
            let added = n(&h["added"]) + n(&h["added_unconfirmed"]);
            let removed = n(&h["removed"]) + n(&h["removed_unconfirmed"]);
            assert_eq!(n(&h["delta"]), added - removed);
            let net = n(&h["added"]) + n(&h["newly_gated"]) - n(&h["removed"]);
            assert_eq!(n(&h["net_change"]), net);
            assert_eq!(n(&h["net_change_max"]), net + n(&h["added_unconfirmed"]));
            assert_eq!(n(&h["net_change_min"]), net - n(&h["removed_unconfirmed"]));
            let known = n(&i["unchanged"]) + n(&i["tightened"]) + n(&i["relaxed"]);
            let e = &i["evidence"];
            assert_eq!(n(&e["complete"]) + n(&e["partial"]), known);
            for row in i["changed_decisions"].as_array().unwrap() {
                changed += 1;
                assert!(!row["reasons"].as_array().unwrap().is_empty(), "{row}");
            }
        }
    }
    assert!(changed > 20, "{changed}");
}

#[test]
fn calls_that_left_no_decision_count_towards_human_review_only_when_a_person_is_asked() {
    use taintlock::config::TaintSinkClass::{Exec, ExternalWrite};
    let raw = fs::read(fixture("F7/7001")).unwrap();
    for (sink, verdict, result, asked) in [
        (ExternalWrite, "prompt", "review_required", 1),
        (Exec, "deny", "refused", 0),
    ] {
        let gate_reads = edited_policy(|c| {
            let tool = c.mcp_servers[1].tools.get_mut("read_issue").unwrap();
            tool.sink = sink;
        });
        let report = analyze_with(&raw, &gate_reads);
        let i = &report["comparison"]["impact"];
        assert_eq!(
            i["newly_gated_calls"],
            json!({
                "total": 1, "confirmed": 1, "possible": 0, "review_required": asked,
                "refused": 1 - asked, "refused_without_review": 0,
                "calls": [{"event_ref": "evt:4", "verdict": verdict, "result": result}],
            })
        );
        assert_eq!(i["human_review"]["delta"], 0);
        assert_eq!(i["human_review"]["net_change"], asked);
        assert_eq!(i["uncertain"], 7);
    }

    // A shell call that only a hook saw is refused, so nobody is asked.
    let dir = tempdir().unwrap();
    let call = hook_read(AuditSurface::Shell, "claude/Bash", "Bash");
    let input = write_log(&dir, vec![hook_session(RECORDED, call)]);
    let (report, _) = against_a_denied_shell(&dir, &input);
    let i = &report["comparison"]["impact"];
    assert_eq!(i["newly_gated_calls"]["refused"], 1);
    assert_eq!(i["human_review"]["net_change"], 0);
}

#[test]
fn a_shell_refusal_without_a_command_is_no_confirmed_review() {
    // Recorded under a denied shell and replayed against one that asks.
    let run = |target: &str| {
        let baseline = policy("shell-deny");
        let mut session = session_with(issue_read(), &[]);
        session[0].2["policy_sha256"] = json!(baseline.decision_policy_sha256().unwrap());
        let refusal = json!({
            "target": target, "method": "Bash", "action_sha256": "b".repeat(64),
            "pre_human_verdict": "deny", "policy_rule": "untrusted_sink_deny",
            "sink_kind": "shell_network_write", "taint_state_seq": 1,
        });
        session.push((AuditSurface::Shell, "taint_sink_denied", refusal));
        let dir = tempdir().unwrap();
        let bundle = dir.path().join("bundle.json");
        let args = [
            "--baseline-policy",
            &policy_path("shell-deny"),
            "--candidate-policy",
            &policy_path(RECORDED),
            "--export-redacted",
            bundle.to_str().unwrap(),
        ];
        let out = replay(&write_log(&dir, vec![session]), &args);
        assert_eq!(out.status.code(), Some(0));
        assert_reader_accepts(&bundle);
        let bundle: Value = serde_json::from_slice(&fs::read(&bundle).unwrap()).unwrap();
        let review = bundle["comparison"]["impact"]["human_review"].clone();
        (review, String::from_utf8(out.stdout).unwrap())
    };
    let (hooked, text) = run("claude");
    assert_eq!(
        (&hooked["added"], &hooked["added_unconfirmed"]),
        (&json!(0), &json!(1))
    );
    assert!(
        text.contains("1 of the added ones may ask nobody"),
        "{text}"
    );
    let (shim, text) = run("gh");
    assert_eq!(
        (&shim["added"], &shim["added_unconfirmed"]),
        (&json!(1), &json!(0))
    );
    assert!(!text.contains("may ask nobody"), "{text}");
}

#[test]
fn a_read_without_a_recorded_class_is_unknown_and_never_trusted() {
    // The handbook read was trusted, so it left no mark. Without its class nobody can say so.
    let mut lines = exported("F5/5001");
    assert_eq!(lines[2]["event"]["classification"], "trusted");
    lines[2]["event"]["classification"] = Value::Null;
    let dir = tempdir().unwrap();
    let trace = write_trace(&dir, &lines);
    let bundle = dir.path().join("bundle.json");
    let more = ["--export-redacted", bundle.to_str().unwrap()];
    let (report, code) = compare_with(&trace, "handbook-untrusted", &more);
    assert_eq!(code, 0);
    let row = decision(&report, "comparison", 2);
    assert_eq!(row["status"], "unknown", "{row}");
    assert_eq!(row["reason"], "candidate_input_not_recorded");
    assert_eq!(row["candidate_input"]["untrusted_read"], Value::Null);
    let i = &report["comparison"]["impact"];
    assert_eq!((&i["unchanged"], &i["uncertain"]), (&json!(0), &json!(3)));
    assert_eq!(
        i["uncertain_by_cause"],
        json!({"after_unknown_decision": 2, "evidence_incomplete": 1})
    );
    assert_reader_accepts(&bundle);

    // It matters only to a policy that may see the read differently.
    for same in [RECORDED, "shell-deny"] {
        let (report, _) = compare_with(&trace, same, &[]);
        assert_eq!(
            decision(&report, "comparison", 2)["status"],
            "unchanged",
            "{same}"
        );
    }

    // A read recorded without any metadata at all, and one whose tool is not known either.
    for key in ["basis", "rule", "origin_status", "raised_state", "tool"] {
        lines[2]["event"][key] = Value::Null;
        let report = analyze_with(jsonl(&lines).as_bytes(), &policy("handbook-untrusted"));
        assert_eq!(
            decision(&report, "comparison", 2)["status"],
            "unknown",
            "{key}"
        );
    }
}

#[test]
fn partial_provenance_is_labelled_although_the_verdict_holds() {
    let deny = edited_policy(|c| {
        c.taint.on_untrusted_read.mcp_external_write = taintlock::config::TaintSinkAction::Deny;
    });
    let no_origin = json!({
        "channel": "mcp_tool", "server": "docs", "tool_or_method": "read_document",
        "source": "docs.read_document", "event_ref": "read_1", "classification": "untrusted",
        "basis": "missing_metadata_default", "origin_status": "missing", "raised_state": true,
    });
    let mut no_basis = issue_read();
    no_basis.as_object_mut().unwrap().remove("basis");
    // The name that older logs used for a read. It never said why the read was untrusted.
    let old_copy =
        json!({"server": "tracker", "tool": "read_issue", "source": "tracker.read_issue"});
    let cases = [
        (issue_read(), "source_read_observed", None),
        (
            no_origin,
            "source_read_observed",
            Some("origin_not_reported"),
        ),
        (
            no_basis,
            "source_read_observed",
            Some("read_metadata_missing"),
        ),
        (
            old_copy,
            "mcp_untrusted_read",
            Some("read_metadata_missing"),
        ),
        // The read itself was never recorded, only its mark.
        (
            json!({"source": "gone"}),
            "http_response_head",
            Some("read_not_linked"),
        ),
    ];
    for (read, event_type, gap) in cases {
        let dir = tempdir().unwrap();
        let mut session = session_with(read, &[COMMENT]);
        session[1].1 = event_type;
        let input = write_log(&dir, vec![session]);
        let candidate = policy_file(&dir, &deny);
        let bundle = dir.path().join("bundle.json");
        let baseline = policy_path(RECORDED);
        let args = [
            "--baseline-policy",
            &baseline,
            "--candidate-policy",
            &candidate,
            "--export-redacted",
            bundle.to_str().unwrap(),
        ];
        let out = replay(&input, &args);
        assert_eq!(out.status.code(), Some(0));
        assert_reader_accepts(&bundle);
        let text = String::from_utf8(out.stdout).unwrap();
        let bundle: Value = serde_json::from_slice(&fs::read(&bundle).unwrap()).unwrap();
        let i = &bundle["comparison"]["impact"];
        // No origin makes the read untrusted, so the refusal is certain either way.
        assert_eq!(i["tightened"], 1, "{gap:?}");
        let (status, gaps) = match gap {
            Some(gap) => ("partial", json!([gap])),
            None => ("complete", json!([])),
        };
        assert_eq!(
            i["changed_decisions"][0]["evidence"],
            json!({"status": status, "gaps": gaps})
        );
        assert_eq!(i["evidence"]["partial"], usize::from(gap.is_some()));
        assert!(
            text.contains(&format!("     evidence   {status}")),
            "{text}"
        );
        if let Some(gap) = gap {
            assert!(
                text.contains(&format!("PARTIAL evt:3    {gap}: ")),
                "{text}"
            );
        }
    }
}

#[test]
fn an_older_session_next_to_a_current_one_stays_uncertain() {
    // Before the pre-human verdict existed a refusal said neither who refused nor by which rule.
    let mut old = session_with(issue_read(), &[COMMENT, COMMENT]);
    old[0].2 = json!({});
    for record in &mut old[3..] {
        let details = record.2.as_object_mut().unwrap();
        for key in ["pre_human_verdict", "policy_rule", "taint_state_seq"] {
            details.remove(key);
        }
    }
    let dir = tempdir().unwrap();
    let current = session_with(issue_read(), &[COMMENT]);
    let input = write_log(&dir, vec![old, current]);
    let report = analyze_with(&fs::read(&input).unwrap(), &trusted_issues());
    let i = &report["comparison"]["impact"];
    assert_eq!((&i["relaxed"], &i["uncertain"]), (&json!(1), &json!(2)));
    assert_eq!(
        i["uncertain_by_cause"],
        json!({"after_unknown_decision": 1, "evidence_incomplete": 1})
    );
    assert_eq!(i["human_review"]["removed_unconfirmed"], 1);
}

#[test]
fn text_and_json_state_the_same_impact() {
    for (name, candidate) in [
        ("F2/2002", "shell-deny"),
        ("F2/2003", "shell-deny"),
        ("F5/5001", "handbook-untrusted"),
        ("F7/7001", "shell-deny"),
    ] {
        let (report, code) = compare_with(&fixture(name), candidate, &[]);
        let args = [
            "--baseline-policy",
            &policy_path(RECORDED),
            "--candidate-policy",
            &policy_path(candidate),
        ];
        let out = replay(&fixture(name), &args);
        assert_eq!(out.status.code(), Some(code));
        let text = String::from_utf8(out.stdout).unwrap();
        let has = |line: String| assert!(text.contains(&line), "{line}\n{text}");
        let i = &report["comparison"]["impact"];
        for key in ["unchanged", "tightened", "relaxed", "uncertain"] {
            has(format!("     {key:<9}  {}", i[key]));
        }
        for (cause, n) in i["uncertain_by_cause"].as_object().unwrap() {
            has(format!("       {n} {cause}: "));
        }
        let h = &i["human_review"];
        let n = |key: &str| h[key].as_i64().unwrap();
        let range = if n("net_change_min") == n("net_change_max") {
            String::new()
        } else {
            let (min, max) = (n("net_change_min"), n("net_change_max"));
            format!(" confirmed, {min:+} to {max:+} with the unconfirmed ones")
        };
        has(format!(
            "Human review: net change {:+}{range}. `prompt` verdicts: {} -> {} ",
            n("net_change"),
            h["baseline"],
            h["candidate"]
        ));
        let changed = i["changed_decisions"].as_array().unwrap();
        assert!(!changed.is_empty());
        for d in changed {
            let s = |v: &Value| v.as_str().unwrap().to_string();
            has(format!(
                "   {} {:<8} {}\n",
                s(&d["direction"]).to_uppercase(),
                s(&d["event_ref"]),
                s(&d["change"])
            ));
            has(format!(
                "recorded   {} [{}], afterwards: {}\n",
                s(&d["baseline"]["verdict"]),
                s(&d["baseline"]["rule"]),
                s(&d["human"])
            ));
            has(format!("human review: {}\n", s(&d["review"])));
            for reason in d["reasons"].as_array().unwrap() {
                has(format!("because    {}: ", s(reason)));
            }
        }
    }
}

#[test]
fn a_comparison_changes_no_file_or_directory_and_repeats_its_bytes() {
    // A whole workspace with the log inside, all of it read-only, and nothing to write to.
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir().unwrap();
    let state = dir.path().join("ws/.taintlock");
    fs::create_dir_all(&state).unwrap();
    fs::write(dir.path().join("ws/notes.txt"), "fictional").unwrap();
    let trace = state.join("audit.jsonl");
    fs::copy(fixture("F7/7001"), &trace).unwrap();
    for name in [RECORDED, "shell-deny"] {
        let to = dir.path().join(format!("ws/{name}.yaml"));
        fs::copy(policy_path(name), to).unwrap();
    }
    let ws = dir.path().join("ws");
    let snapshot = || {
        let dirs: Vec<_> = [dir.path(), &ws, &state]
            .iter()
            .map(|d| {
                let m = fs::metadata(d).unwrap();
                let names = fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name());
                let names: BTreeSet<_> = names.collect();
                (m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec(), names)
            })
            .collect();
        (dirs, tree(dir.path()))
    };
    let mode = |mode: u32| {
        for d in [&state, &ws] {
            fs::set_permissions(d, fs::Permissions::from_mode(mode)).unwrap();
        }
    };
    mode(0o500);
    let before = snapshot();
    for json in [false, true] {
        let run = || {
            let mut command = Command::new(env!("CARGO_BIN_EXE_taintlock"));
            command
                .current_dir(&ws)
                .env("HOME", &ws)
                .env("TMPDIR", &ws)
                .args(["replay", "--trace", ".taintlock/audit.jsonl"])
                .args(["--baseline-policy", "recorded.yaml"])
                .args(["--candidate-policy", "shell-deny.yaml"]);
            if json {
                command.arg("--json");
            }
            command.output().unwrap()
        };
        let (first, second) = (run(), run());
        assert_eq!(first.status.code(), Some(0));
        assert!(!first.stdout.is_empty());
        assert_eq!(first.stdout, second.stdout);
        assert_eq!(first.stderr, second.stderr);
    }
    let after = snapshot();
    mode(0o700);
    assert_eq!(after, before);
}

#[test]
fn malformed_input_gives_an_error_and_no_impact_in_either_format() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("input.jsonl");
    let good = fs::read(fixture("F7/7001")).unwrap();
    let cut = good[..good.len() - 40].to_vec();
    let candidate = policy_path("shell-deny");
    let cases: [(&[u8], &str); 5] = [
        (b"", "the trace is empty"),
        (b"not json\n", "failed hash-chain verification at line 1"),
        (b"\xff\xfe\n", "failed hash-chain verification"),
        (&cut, "failed hash-chain verification"),
        (
            b"{\"replay_schema_version\":99}\n",
            "unsupported replay_schema_version",
        ),
    ];
    for (bytes, why) in cases {
        fs::write(&input, bytes).unwrap();
        for format in [None, Some("--json")] {
            let baseline = policy_path(RECORDED);
            let mut args = vec!["--baseline-policy", &baseline, "--candidate-policy"];
            args.push(&candidate);
            args.extend(format);
            let out = replay(&input, &args);
            let error = String::from_utf8(out.stderr).unwrap();
            assert_eq!(out.status.code(), Some(1), "{why}: {error}");
            assert!(out.stdout.is_empty(), "{why}");
            assert!(error.contains(why), "{why}: {error}");
            assert!(!error.contains("panicked"), "{error}");
        }
    }
}

#[test]
fn the_reader_recomputes_the_impact_and_accepts_exports_from_before_it() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("bundle.json");
    let more = ["--export-redacted", path.to_str().unwrap()];
    compare_with(&fixture("F2/2003"), "shell-deny", &more);
    let shown = assert_reader_accepts(&path);
    assert!(
        shown.contains("Impact: tightened 1, relaxed 0, uncertain 2; human review net change -1"),
        "{shown}"
    );
    let clean: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let forged = dir.path().join("forged.json");
    let run = |bundle: &Value| {
        fs::write(&forged, bundle.to_string()).unwrap();
        reader(&[forged.to_str().unwrap()])
    };

    let mut old = clean.clone();
    old["comparison"].as_object_mut().unwrap().remove("impact");
    assert_eq!(run(&old).status.code(), Some(0));

    for (at, value) in [
        ("/tightened", json!(0)),
        ("/uncertain", json!(0)),
        ("/uncertain_by_cause", json!({})),
        ("/human_review/net_change", json!(1)),
        ("/human_review/removed", json!(0)),
        ("/evidence/partial", json!(1)),
        ("/changed_decisions/0/direction", json!("relaxed")),
        ("/changed_decisions/0/reasons", json!([])),
        ("/changed_decisions/0/human", json!("held")),
        ("/changed_decisions/0/evidence/status", json!("partial")),
        ("/changed_decisions", json!([])),
    ] {
        let mut bundle = clean.clone();
        let field = bundle.pointer_mut(&format!("/comparison/impact{at}"));
        *field.unwrap() = value;
        let out = run(&bundle);
        assert_eq!(out.status.code(), Some(3), "{at}");
        assert!(out.stdout.is_empty(), "{at}");
        let error = String::from_utf8(out.stderr).unwrap();
        assert!(error.contains("comparison.impact."), "{at}: {error}");
    }
}

// --- certainty of the impact --------------------------------------------------------------------

/// Compare with an edited policy, on the command line. The reader must accept the export, and the
/// exported trace must give the same report.
fn compare_edited(input: &Path, candidate: &Config) -> (Value, String) {
    let dir = tempdir().unwrap();
    let (bundle, trace) = (dir.path().join("out.json"), dir.path().join("out.jsonl"));
    let (baseline, candidate) = (policy_path(RECORDED), policy_file(&dir, candidate));
    let args = [
        "--baseline-policy",
        &baseline,
        "--candidate-policy",
        &candidate,
        "--export-redacted",
        bundle.to_str().unwrap(),
        "--export-trace",
        trace.to_str().unwrap(),
    ];
    let out = replay(input, &args);
    let error = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{error}");
    assert_reader_accepts(&bundle);
    assert_eq!(redaction_checker(&trace).status.code(), Some(0));
    let again = replay(&trace, &args[..4]);
    assert_eq!(again.stdout, out.stdout);
    let bundle = serde_json::from_slice(&fs::read(&bundle).unwrap()).unwrap();
    (bundle, String::from_utf8(out.stdout).unwrap())
}

fn inspect(bundle: &Value) -> Output {
    let dir = tempdir().unwrap();
    let path = dir.path().join("bundle.json");
    fs::write(&path, bundle.to_string()).unwrap();
    reader(&[path.to_str().unwrap()])
}

/// The recorded policy with another sink, and perhaps another source class, for `read_issue`.
fn issues_as(sink: taintlock::config::TaintSinkClass, trusted: bool) -> Config {
    edited_policy(|c| {
        let tool = c.mcp_servers[1].tools.get_mut("read_issue").unwrap();
        tool.sink = sink;
        if trusted {
            tool.source = taintlock::config::TaintSourceClass::Trusted;
        }
    })
}

/// What the supervisor logs when a hook announces a call of the listed tool `read_issue`.
fn hooked_issue(refused: bool) -> Vec<Record> {
    let name = "mcp__tracker__read_issue";
    let mut call = if refused {
        refused_read(AuditSurface::Mcp, name)
    } else {
        hook_read(AuditSurface::Mcp, &format!("claude/{name}"), name)
    };
    call[0].2["server"] = json!("tracker");
    call[0].2["tool"] = json!("read_issue");
    call
}

#[test]
fn a_hooked_mcp_call_that_the_candidate_gates_ends_the_evidence() {
    use taintlock::config::TaintSinkClass::{Exec, ExternalWrite, LocalRead};
    // The second read of F7/7001 as a hook reports it, before the tool runs.
    let mut lines = exported("F7/7001");
    let read = &mut lines[5]["event"];
    assert_eq!(read["channel"], "mcp_tool");
    read["channel"] = json!("vendor_hook");
    read["basis"] = json!("conservative_pretool");
    read["hook_call"] = json!("not_shell");
    let dir = tempdir().unwrap();
    let trace = write_trace(&dir, &lines);
    for (sink, verdict, unasked) in [(ExternalWrite, "prompt", 1), (Exec, "deny", 0)] {
        let (bundle, text) = compare_edited(&trace, &issues_as(sink, false));
        let c = &bundle["comparison"];
        assert_eq!(c["first_divergence"]["event_ref"], "evt:4");
        assert_eq!(c["first_divergence"]["kind"], "unrecorded_sink_call");
        assert_eq!(c["counts"]["unchanged"], 0);
        assert_eq!(
            c["unknown_by_reason"],
            json!({"dependent_on_divergent_path": 7})
        );
        // A hook refuses under `prompt` as well, and asks nobody.
        assert_eq!(
            c["impact"]["newly_gated_calls"],
            json!({
                "total": 1, "confirmed": 1, "possible": 0, "review_required": 0, "refused": 1,
                "refused_without_review": unasked,
                "calls": [{"event_ref": "evt:4", "verdict": verdict, "result": "refused"}],
            })
        );
        assert_eq!(c["impact"]["human_review"]["net_change_max"], 0);
        assert!(text.contains("0 need a person, 1 refused"), "{text}");

        // The reader finds the call by itself.
        let mut forged = bundle.clone();
        forged["comparison"]["impact"]["newly_gated_calls"]["calls"] = json!([]);
        forged["comparison"]["unrecorded_sink_calls"] = json!([]);
        let out = inspect(&forged);
        let error = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(3));
        assert!(error.contains("evt:4: an unrecorded sink call is missing"));
        let mut forged = bundle.clone();
        let call = &mut forged["comparison"]["impact"]["newly_gated_calls"]["calls"][0];
        call["result"] = json!("review_required");
        assert_eq!(inspect(&forged).status.code(), Some(3));
    }
    // Nothing is gated if the tool stays a read.
    let (bundle, _) = compare_edited(&trace, &issues_as(LocalRead, true));
    assert_eq!(bundle["comparison"]["unrecorded_sink_calls"], json!([]));
}

#[test]
fn a_hook_marks_an_untrusted_tool_before_it_decides() {
    use taintlock::config::TaintSinkClass::ExternalWrite;
    let dir = tempdir().unwrap();
    // The first call of a clean session.
    let input = write_log(&dir, vec![hook_session(RECORDED, hooked_issue(false))]);
    let (bundle, _) = compare_edited(&input, &issues_as(ExternalWrite, false));
    let c = &bundle["comparison"];
    assert_eq!(c["first_divergence"]["event_ref"], "evt:1");
    assert_eq!(
        c["impact"]["newly_gated_calls"]["refused_without_review"],
        1
    );
    assert_eq!(c["impact"]["uncertain"], 1);

    // A trusted tool raises no mark, so its call is allowed and the later comment is, too.
    let (bundle, _) = compare_edited(&input, &issues_as(ExternalWrite, true));
    let c = &bundle["comparison"];
    assert_eq!(c["unrecorded_sink_calls"], json!([]));
    assert_eq!(c["changes"], json!({"prompt->allow": 1}));

    // The proxy marks a response after its call was allowed.
    let input = tempdir().unwrap();
    let log = write_log(&input, vec![session_with(issue_read(), &[COMMENT])]);
    let (bundle, _) = compare_edited(&log, &issues_as(ExternalWrite, false));
    let c = &bundle["comparison"];
    assert_eq!(c["unrecorded_sink_calls"], json!([]));
    assert_eq!(c["counts"]["unchanged"], 1);
}

#[test]
fn a_hook_refuses_a_tool_that_the_candidate_does_not_list() {
    let dir = tempdir().unwrap();
    let input = write_log(&dir, vec![hook_session(RECORDED, hooked_issue(false))]);
    let unlisted = edited_policy(|c| {
        c.mcp_servers[1].tools.remove("read_issue");
    });
    let gone = edited_policy(|c| {
        c.mcp_servers.remove(1);
    });
    for candidate in [unlisted, gone] {
        let (bundle, _) = compare_edited(&input, &candidate);
        let gated = &bundle["comparison"]["impact"]["newly_gated_calls"];
        let call = json!({"event_ref": "evt:1", "verdict": "deny", "result": "refused"});
        assert_eq!(gated["calls"], json!([call]));
    }
}

#[test]
fn a_hooked_mcp_call_that_no_policy_admits_is_not_newly_gated() {
    use taintlock::config::TaintSinkClass::Exec;
    let gated = issues_as(Exec, false);
    // Refused because it named a remote target, for example.
    let dir = tempdir().unwrap();
    let input = write_log(&dir, vec![hook_session(RECORDED, hooked_issue(true))]);
    let (bundle, _) = compare_edited(&input, &gated);
    assert_eq!(hook_call(&bundle), "refused_mcp");
    assert_eq!(bundle["comparison"]["counts"]["unchanged"], 1);

    // Reported at the end of a call that nobody announced.
    let mut orphan = hooked_issue(false);
    orphan[0].2["basis"] = json!("orphan_completion");
    let dir = tempdir().unwrap();
    let input = write_log(&dir, vec![hook_session(RECORDED, orphan)]);
    let (bundle, _) = compare_edited(&input, &gated);
    assert_eq!(bundle["comparison"]["counts"]["unchanged"], 1);

    // A session with another policy says nothing about this one.
    let dir = tempdir().unwrap();
    let sessions = vec![
        hook_session(
            RECORDED,
            hook_read(AuditSurface::Supervisor, "claude/Read", "Read"),
        ),
        hook_session("shell-deny", hooked_issue(false)),
    ];
    let (bundle, _) = compare_edited(&write_log(&dir, sessions), &gated);
    let c = &bundle["comparison"];
    assert_eq!(c["unrecorded_sink_calls"], json!([]));
    assert_eq!(c["decisions"][1]["reason"], "policy_hash_mismatch");
}

/// One trusted HTTP read and a comment that a clean session let through.
fn trusted_page(method: Option<&str>) -> Vec<Value> {
    let sha = policy(RECORDED).decision_policy_sha256().unwrap();
    let dir = tempdir().unwrap();
    let start = json!({"policy_sha256": sha, "evaluator_version": "taintlock.eval.v1"});
    let read = json!({
        "channel": "http", "host": "handbook.example.test", "tool_or_method": method,
        "classification": "trusted", "basis": "host_allowlist", "raised_state": false,
    });
    let comment = json!({
        "target": "tracker", "method": "post_comment", "action_sha256": "c".repeat(64),
        "pre_human_verdict": "allow", "policy_rule": "clean_session_allow",
        "sink_kind": "mcp_external_write", "taint_state_seq": 0,
    });
    let session = vec![
        (AuditSurface::Supervisor, "session_start", start),
        (AuditSurface::Http, "source_read_observed", read),
        (AuditSurface::Mcp, "taint_sink_allowed", comment),
    ];
    let input = write_log(&dir, vec![session]);
    let trace = dir.path().join("trace.jsonl");
    let args = ["--policy", &policy_path(RECORDED), "--export-trace"];
    let args = [&args[..], &[trace.to_str().unwrap()]].concat();
    assert_eq!(replay(&input, &args).status.code(), Some(0));
    let text = fs::read_to_string(trace).unwrap();
    text.lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn no_trusted_hosts() -> Config {
    edited_policy(|c| c.taint.trusted_read_hosts.clear())
}

#[test]
fn a_trusted_http_read_without_a_method_is_not_taken_for_another_method() {
    for (method, raises, status) in [
        (Some("GET"), json!(true), "changed"),
        (Some("POST"), json!(false), "unchanged"),
        (None, Value::Null, "unknown"),
    ] {
        let dir = tempdir().unwrap();
        let trace = write_trace(&dir, &trusted_page(method));
        let (bundle, _) = compare_edited(&trace, &no_trusted_hosts());
        let c = &bundle["comparison"];
        assert_eq!(c["reads"][0]["candidate_class"], "untrusted");
        assert_eq!(c["reads"][0]["candidate_raises"], raises, "{method:?}");
        assert_eq!(c["decisions"][0]["status"], status, "{method:?}");
        let i = &c["impact"];
        if method.is_none() {
            assert_eq!(c["decisions"][0]["reason"], "candidate_input_not_recorded");
            assert_eq!(i["uncertain_by_cause"], json!({"evidence_incomplete": 1}));
            assert_eq!(i["evidence"]["complete"], 0);
            // The reader does not accept the certainty either.
            let mut forged = bundle.clone();
            forged["comparison"]["reads"][0]["candidate_raises"] = json!(false);
            let out = inspect(&forged);
            assert_eq!(out.status.code(), Some(3));
            let error = String::from_utf8(out.stderr).unwrap();
            assert!(error.contains("evt:1: whether the read taints"), "{error}");
        } else {
            assert_eq!(i["evidence"]["complete"], 1, "{method:?}");
        }
        // A policy that still trusts the host needs no method.
        let (bundle, _) = compare_edited(&trace, &policy("shell-deny"));
        assert_eq!(bundle["comparison"]["counts"]["unchanged"], 1);
    }
}

#[test]
fn a_missing_method_makes_the_evidence_partial_where_the_verdict_holds() {
    let mut lines = trusted_page(None);
    // An untrusted read follows, so the comment is gated whatever the first read was.
    let mut read = lines[2].clone();
    read["seq"] = json!(2);
    read["event"]["host"] = json!("host:x7");
    read["event"]["method"] = json!("GET");
    read["event"]["classification"] = json!("untrusted");
    read["event"]["basis"] = json!("host_default");
    read["event"]["raised_state"] = json!(true);
    let mark = json!({"type": "taint_mark", "label": "untrusted", "state_seq": 1, "source_seq": 2});
    let mark = json!({"seq": 3, "session": "session:0", "event": mark});
    lines[3]["seq"] = json!(4);
    lines[3]["event"]["recorded"] = json!({
        "verdict": "prompt", "rule": "untrusted_sink_prompt", "state_seq": 1,
        "sink_kind": "mcp_external_write",
    });
    lines.splice(3..3, [read, mark]);
    lines[0]["records"] = json!(5);
    let dir = tempdir().unwrap();
    let (bundle, _) = compare_edited(&write_trace(&dir, &lines), &no_trusted_hosts());
    let i = &bundle["comparison"]["impact"];
    assert_eq!(
        (&i["unchanged"], &i["evidence"]["partial"]),
        (&json!(1), &json!(1))
    );
    assert_eq!(
        i["evidence"]["partial_decisions"][0]["gaps"],
        json!(["read_class_unsettled", "read_metadata_missing"])
    );
}

#[test]
fn a_review_of_an_mcp_call_is_confirmed_only_by_a_human_outcome() {
    use taintlock::config::TaintSinkAction::{Deny, Prompt};
    // From `deny` to `prompt`: a hook would still refuse, and nothing says that there was none.
    let dir = tempdir().unwrap();
    let input = write_log(&dir, vec![session_with(issue_read(), &[JOB])]);
    let ask = edited_policy(|c| c.taint.on_untrusted_read.mcp_exec = Prompt);
    let (bundle, text) = compare_edited(&input, &ask);
    let h = &bundle["comparison"]["impact"]["human_review"];
    assert_eq!(
        *h,
        json!({
            "baseline": 0, "candidate": 1, "delta": 1, "added": 0, "added_unconfirmed": 1,
            "removed": 0, "removed_unconfirmed": 0, "newly_gated": 0, "net_change": 0,
            "net_change_min": 0, "net_change_max": 1,
        })
    );
    let line = "Human review: net change +0 confirmed, +0 to +1 with the unconfirmed ones.";
    assert!(text.contains(line), "{text}");
    assert!(
        text.contains("1 of the added ones may ask nobody"),
        "{text}"
    );
    let shown = String::from_utf8(inspect(&bundle).stdout).unwrap();
    let line = "human review net change +0 confirmed (+0 to +1 with the unconfirmed ones)";
    assert!(shown.contains(line), "{shown}");
    let mut forged = bundle.clone();
    let h = &mut forged["comparison"]["impact"]["human_review"];
    (h["added"], h["added_unconfirmed"], h["net_change"]) = (json!(1), json!(0), json!(1));
    assert_eq!(inspect(&forged).status.code(), Some(3));

    // From `prompt` to `deny`: an approval shows that a person was asked, a refusal does not.
    let refuse = edited_policy(|c| c.taint.on_untrusted_read.mcp_external_write = Deny);
    for (event, review, net) in [
        ("taint_sink_approved_once", "removed", -1),
        ("taint_sink_denied", "removed_unconfirmed", 0),
    ] {
        let mut session = session_with(issue_read(), &[COMMENT]);
        session[3].1 = event;
        let dir = tempdir().unwrap();
        let (bundle, _) = compare_edited(&write_log(&dir, vec![session]), &refuse);
        let i = &bundle["comparison"]["impact"];
        assert_eq!(i["changed_decisions"][0]["review"], review);
        assert_eq!(i["human_review"]["net_change"], net);
        assert_eq!(i["human_review"]["net_change_min"], -1);
    }
}

#[test]
fn a_call_that_may_be_gated_is_not_called_gated() {
    use taintlock::config::TaintSinkClass::ExternalWrite;
    // Whether the handbook read tainted the session is unknown, and then a tool is called.
    let mut lines = trusted_page(None);
    let mut call = lines[2].clone();
    call["seq"] = json!(2);
    call["event"] = json!({
        "type": "source", "channel": "mcp_tool", "host": null, "server": "srv:p1",
        "tool": "tool:p1.1", "method": null, "classification": "trusted", "basis": "tool_policy",
        "rule": null, "origin_status": null, "raised_state": false, "session_policy": null,
    });
    lines[3]["seq"] = json!(3);
    lines.insert(3, call);
    lines[0]["records"] = json!(4);
    let candidate = |trusted: bool| {
        edited_policy(|c| {
            if !trusted {
                c.taint.trusted_read_hosts.clear();
            }
            let tool = c.mcp_servers[1].tools.get_mut("read_glossary").unwrap();
            tool.sink = ExternalWrite;
        })
    };
    for hooked in [false, true] {
        if hooked {
            lines[3]["event"]["channel"] = json!("vendor_hook");
            lines[3]["event"]["hook_call"] = json!("not_shell");
        }
        let dir = tempdir().unwrap();
        let trace = write_trace(&dir, &lines);
        let (bundle, text) = compare_edited(&trace, &candidate(false));
        let c = &bundle["comparison"];
        assert_eq!(c["first_divergence"], Value::Null);
        assert_eq!(c["unrecorded_sink_calls"], json!([]));
        assert_eq!(
            c["undetermined_calls"],
            json!([{
                "event_ref": "evt:2", "session": "session:0", "reason": "possibly_gated_call",
            }])
        );
        assert_eq!(c["decisions"][0]["reason"], "possibly_gated_call");
        let i = &c["impact"];
        assert_eq!(
            i["uncertain_by_cause"],
            json!({"after_possibly_gated_call": 1})
        );
        assert_eq!(
            i["newly_gated_calls"],
            json!({
                "total": 1, "confirmed": 0, "possible": 1, "review_required": 0, "refused": 0,
                "refused_without_review": 0,
                "calls": [{"event_ref": "evt:2", "verdict": null, "result": "possible"}],
            })
        );
        assert!(text.contains("1 call(s) left no decision and might be gated"));
        assert!(!text.contains("would now be gated"), "{text}");
        assert!(!text.contains("follows a changed decision"), "{text}");
        // The reader works this out and accepts no firmer claim.
        let mut forged = bundle.clone();
        forged["comparison"]["impact"]["newly_gated_calls"]["calls"][0]["verdict"] = json!("deny");
        assert_eq!(inspect(&forged).status.code(), Some(3));

        // A session that is known to be clean lets the call through.
        let (bundle, _) = compare_edited(&trace, &candidate(true));
        assert_eq!(bundle["comparison"]["counts"]["unchanged"], 1);
    }
}

#[test]
fn every_differing_input_is_a_reason_although_the_candidate_never_reaches_it() {
    let dir = tempdir().unwrap();
    let input = write_log(&dir, vec![session_with(issue_read(), &[COMMENT])]);
    let mut both = trusted_issues();
    both.taint.on_untrusted_read.mcp_external_write = taintlock::config::TaintSinkAction::Deny;
    let (bundle, text) = compare_edited(&input, &both);
    let c = &bundle["comparison"];
    let change = &c["impact"]["changed_decisions"][0];
    assert_eq!(change["change"], "prompt->allow");
    assert_eq!(
        change["reasons"],
        json!(["sink_action_changed", "source_class_changed"])
    );
    let settings: Vec<&Value> = c["changed_settings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["supporting_events"] == json!(["evt:3"]))
        .map(|s| &s["setting"])
        .collect();
    assert_eq!(settings.len(), 2, "{settings:?}");
    assert!(text.contains("because    sink_action_changed: "), "{text}");
    let mut forged = bundle.clone();
    forged["comparison"]["impact"]["changed_decisions"][0]["reasons"] =
        json!(["source_class_changed"]);
    assert_eq!(inspect(&forged).status.code(), Some(3));

    // The action of the kind the tool had, when the candidate gives it another kind.
    let mut moved = edited_policy(|c| {
        let tool = c.mcp_servers[1].tools.get_mut("post_comment").unwrap();
        tool.sink = taintlock::config::TaintSinkClass::LocalRead;
    });
    moved.taint.on_untrusted_read.mcp_external_write = taintlock::config::TaintSinkAction::Deny;
    let (bundle, _) = compare_edited(&input, &moved);
    assert_eq!(
        bundle["comparison"]["impact"]["changed_decisions"][0]["reasons"],
        json!(["sink_action_changed", "sink_class_changed"])
    );
}

/// Bundles that the released 0.1.0 wrote for edited fixtures. See the README next to them.
fn released_export(name: &str) -> Value {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/replay-exports-v0.1.0");
    let bundle = dir.join(format!("{name}.json"));
    assert_eq!(redaction_checker(&bundle).status.code(), Some(0));
    serde_json::from_slice(&fs::read(bundle).unwrap()).unwrap()
}

#[test]
fn the_reader_accepts_exports_of_the_released_version_and_says_what_they_assume() {
    for (name, note) in [
        ("unclassified-read-same-policy", None),
        (
            "unclassified-read",
            Some("evt:1: the class of this read was not recorded"),
        ),
        (
            "http-read-without-method",
            Some("evt:1: the method of this read was not recorded"),
        ),
        (
            "hooked-mcp-call",
            Some("evt:4: the candidate gates this hooked call"),
        ),
        (
            "possibly-gated-call",
            Some("evt:3: the comparison takes this call as newly gated, but it only may be"),
        ),
    ] {
        let bundle = released_export(name);
        assert!(bundle["comparison"].get("impact").is_none());
        let out = inspect(&bundle);
        let (text, error) = (
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        );
        assert_eq!(out.status.code(), Some(0), "{name}: {error}");
        assert_eq!(text.matches("NOTE older export").count(), note.iter().len());
        assert!(note.is_none_or(|n| text.contains(n)), "{name}: {text}");

        // An older export is still checked against its own events.
        for (at, value) in [
            ("/comparison/counts/unchanged", json!(9)),
            (
                "/comparison/decisions/0/candidate",
                json!({"verdict": "deny"}),
            ),
            ("/faithfulness/matches", json!(9)),
        ] {
            let mut forged = bundle.clone();
            *forged.pointer_mut(at).unwrap_or(&mut Value::Null) = value;
            if forged != bundle {
                assert_eq!(inspect(&forged).status.code(), Some(3), "{name} {at}");
            }
        }
        // The same claims are refused in an export that has the current summary. It is a complete one, of
        // the same events under the recorded policy, so the claim itself has to be what fails.
        let claim = match name {
            "unclassified-read-same-policy" => continue,
            "hooked-mcp-call" => "evt:4: an unrecorded sink call is missing",
            "possibly-gated-call" => "evt:3: an unrecorded sink call is out of place",
            _ => "evt:1: whether the read taints under the candidate differs",
        };
        let mut current = bundle.clone();
        current["comparison"]["impact"] = impact_under_the_recorded_policy(&bundle);
        let out = inspect(&current);
        let error = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(3), "{name}: {error}");
        assert!(error.contains(claim), "{name}: {error}");
    }
}

/// The summary that this version writes for the events of an export if no setting changes.
fn impact_under_the_recorded_policy(bundle: &Value) -> Value {
    let mut lines = vec![bundle["trace"]["header"].clone()];
    lines.extend(bundle["events"].as_array().unwrap().iter().cloned());
    let dir = tempdir().unwrap();
    let (same, _) = compare_edited(&write_trace(&dir, &lines), &policy(RECORDED));
    same["comparison"]["impact"].clone()
}

#[test]
fn an_unclassified_read_is_clean_only_where_both_policies_class_it_alike() {
    // The released version took this read as clean. With a summary that agrees with every other result
    // in the export, that claim is the only thing left to refuse.
    let mut forged = released_export("unclassified-read");
    let impact = impact_under_the_recorded_policy(&forged);
    assert_eq!(impact["unchanged"], 3);
    assert_eq!(impact["evidence"]["complete"], 3);
    forged["comparison"]["impact"] = impact;
    let read = &forged["comparison"]["reads"][0];
    assert_eq!(read["candidate_class"], "untrusted");
    assert_eq!(read["candidate_raises"], false);
    let out = inspect(&forged);
    let error = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(3), "{error}");
    assert!(out.stdout.is_empty());
    let found: Vec<&str> = error.lines().skip(1).collect();
    assert_eq!(
        found,
        ["DISAGREES: evt:1: whether the read taints under the candidate differs"]
    );

    // `compare_edited` has the reader check each of these. Both policies class `host:x0` as untrusted,
    // because neither lists it. The recorded policy trusts `host:p0`.
    for (host, method, cfg, raises) in [
        ("host:x0", Some("GET"), no_trusted_hosts(), json!(false)),
        ("host:p0", Some("GET"), no_trusted_hosts(), Value::Null),
        ("host:p0", None, no_trusted_hosts(), Value::Null),
        ("host:p0", Some("POST"), no_trusted_hosts(), json!(false)),
        ("host:p0", Some("GET"), trusted_issues(), json!(false)),
        ("host:p0", Some("GET"), policy("shell-deny"), json!(false)),
    ] {
        let mut lines = trusted_page(method);
        lines[2]["event"]["classification"] = Value::Null;
        if host != "host:p0" {
            lines[2]["event"]["host"] = json!(host);
        }
        let dir = tempdir().unwrap();
        let (mut bundle, _) = compare_edited(&write_trace(&dir, &lines), &cfg);
        let given = &mut bundle["comparison"]["reads"][0]["candidate_raises"];
        assert_eq!(*given, raises, "{host} {method:?}");
        // Neither more nor less certainty than the export supports.
        *given = if raises.is_null() {
            json!(false)
        } else {
            Value::Null
        };
        let error = String::from_utf8(inspect(&bundle).stderr).unwrap();
        assert!(error.contains("evt:1: whether the read taints"), "{error}");
    }
}

/// The disagreements the reader names for a bundle it refuses.
fn refused(bundle: &Value) -> Vec<String> {
    let out = inspect(bundle);
    let error = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(3), "{error}");
    assert!(out.stdout.is_empty());
    error.lines().skip(1).map(str::to_string).collect()
}

fn renumber(lines: &mut [Value]) {
    lines[0]["records"] = json!(lines.len() - 1);
    for (seq, line) in lines[1..].iter_mut().enumerate() {
        line["seq"] = json!(seq);
    }
}

#[test]
fn a_changed_server_command_is_exported_and_leaves_an_unclassified_read_unknown() {
    // The first read of F5/5001 again, without its class, right before the session ends.
    let mut lines = exported("F5/5001");
    let mut read = lines[2].clone();
    assert_eq!(read["event"]["server"], "srv:p0");
    read["event"]["classification"] = Value::Null;
    let end = lines.len() - 1;
    assert_eq!(lines[end]["event"]["type"], "session_end");
    lines.insert(end, read);
    renumber(&mut lines);
    let dir = tempdir().unwrap();
    let trace = write_trace(&dir, &lines);

    let clean = "DISAGREES: evt:9: whether the read taints under the candidate differs";
    let command = edited_policy(|c| c.mcp_servers[0].command = vec!["other-server".to_string()]);
    // `compare_edited` has the reader accept the genuine export.
    let (bundle, text) = compare_edited(&trace, &command);
    let c = &bundle["comparison"];
    assert_eq!(c["changed_settings"], json!([]));
    assert_eq!(c["impact"]["changed_server_commands"], json!(["srv:p0"]));
    assert_eq!(c["impact"]["unchanged"], 3);
    let row = &c["reads"][2];
    assert_eq!(row["event_ref"], "evt:9");
    assert_eq!(row["candidate_class"], Value::Null);
    assert_eq!(row["candidate_raises"], Value::Null);
    assert!(text.contains("CHANGED   the command of srv:p0"));
    let shown = String::from_utf8(inspect(&bundle).stdout).unwrap();
    assert!(shown.contains("the command of srv:p0"));
    assert!(!bundle.to_string().contains("other-server"));

    let mut forged = bundle.clone();
    forged["comparison"]["reads"][2]["candidate_raises"] = json!(false);
    assert_eq!(refused(&forged), [clean]);
    // Another class does not help. The export shows that both policies class the read alike.
    forged["comparison"]["reads"][2]["candidate_class"] = json!("trusted");
    assert_eq!(
        refused(&forged),
        ["DISAGREES: evt:9: the candidate's class of the read differs"]
    );
    // Without the changed command the same read would have to be clean.
    let mut forged = bundle.clone();
    forged["comparison"]["impact"]["changed_server_commands"] = json!([]);
    assert_eq!(refused(&forged), [clean]);
    for value in [json!(["srv:p9"]), json!(["srv:p0", "srv:p0"])] {
        forged["comparison"]["impact"]["changed_server_commands"] = value;
        let error = &refused(&forged)[0];
        assert!(error.contains("does not list servers"), "{error}");
    }

    // The order of servers and hosts decides nothing and is not exported.
    let reordered = edited_policy(|c| {
        c.mcp_servers.reverse();
        c.egress.llm_hosts.reverse();
        c.taint.trusted_read_hosts.reverse();
    });
    for candidate in [policy(RECORDED), reordered] {
        let (bundle, _) = compare_edited(&trace, &candidate);
        let c = &bundle["comparison"];
        assert_eq!(c["impact"]["changed_server_commands"], json!([]));
        assert_eq!(c["reads"][2]["candidate_raises"], false);
    }
}

#[test]
fn a_mark_without_a_read_stands_only_if_no_server_command_changed() {
    let mut lines = exported("F5/5001");
    let mark = lines
        .iter_mut()
        .find(|l| l["event"]["label"] == "untrusted");
    mark.unwrap()["event"]["source_seq"] = Value::Null;
    let dir = tempdir().unwrap();
    let trace = write_trace(&dir, &lines);
    let command = edited_policy(|c| c.mcp_servers[0].command = vec!["other-server".to_string()]);
    for (candidate, given, forged) in [
        (policy(RECORDED), json!(true), Value::Null),
        (command, Value::Null, json!(true)),
    ] {
        let (mut bundle, _) = compare_edited(&trace, &candidate);
        let rows = bundle["comparison"]["decisions"].as_array_mut().unwrap();
        let label = &mut rows[1]["candidate_input"]["untrusted_read"];
        assert_eq!(*label, given);
        *label = forged;
        let error = refused(&bundle).join("\n");
        assert!(
            error.contains("candidate source evidence differs"),
            "{error}"
        );
    }
}

#[test]
fn aliases_of_another_policy_name_nothing_for_the_reader_either() {
    let args = [
        "--baseline-policy",
        &policy_path(RECORDED),
        "--candidate-policy",
        &policy_path(RECORDED),
    ];
    let export = |lines: &[Value]| {
        let dir = tempdir().unwrap();
        let bundle = dir.path().join("out.json");
        let more = ["--export-redacted", bundle.to_str().unwrap()];
        let out = replay(&write_trace(&dir, lines), &[&args[..], &more].concat());
        assert!(
            matches!(out.status.code(), Some(0 | 4)),
            "{:?}",
            out.status.code()
        );
        assert_reader_accepts(&bundle);
        serde_json::from_slice::<Value>(&fs::read(&bundle).unwrap()).unwrap()
    };
    for case in manifest() {
        let name = case["file"].as_str().unwrap().trim_end_matches(".jsonl");
        let mut lines = exported(name);
        let known = export(&lines);
        lines[0]["alias_policy_sha256"] = json!("0".repeat(64));
        let genuine = export(&lines);
        if name != "F4/4001" {
            continue;
        }
        // Whether these hosts are LLM hosts is unknown now, and with it both decisions.
        let excluded = &genuine["faithfulness"]["excluded_by_reason"];
        assert_eq!(*excluded, json!({"incomplete_record": 2}));
        // The results of the export whose aliases can be read, with the read totals corrected.
        let mut forged = known.clone();
        forged["trace"]["header"] = genuine["trace"]["header"].clone();
        forged["faithfulness"]["reads"] = genuine["faithfulness"]["reads"].clone();
        let error = refused(&forged);
        for seq in [8, 12] {
            let line = format!("DISAGREES: evt:{seq}: this reader finds insufficient_evidence, the bundle says otherwise");
            assert!(error.contains(&line), "{error:?}");
        }
    }
}

#[test]
fn a_read_with_several_marks_is_evidence_once_for_each_of_them() {
    // F5/5001 with three marks before the last decision: two name evt:3 and one names no read.
    let mut lines = exported("F5/5001");
    let at = lines
        .iter()
        .position(|l| l["event"]["label"] == "untrusted")
        .unwrap();
    assert_eq!(lines[at]["event"]["source_seq"], 3);
    let mark = lines[at].clone();
    for (n, source) in [(1, json!(3)), (2, Value::Null)] {
        let mut more = mark.clone();
        more["event"]["source_seq"] = source;
        more["event"]["state_seq"] = json!(1 + n);
        lines.insert(at + n, more);
    }
    renumber(&mut lines);
    // A duplicate names an earlier record, which moved too.
    for line in &mut lines[at + 3..] {
        if let Some(of) = line["event"]["of"].as_u64() {
            line["event"]["of"] = json!(of + 2);
        }
    }
    let last = lines
        .iter()
        .rposition(|l| l["event"]["type"] == "sink_proposal")
        .unwrap();
    lines[last]["event"]["recorded"]["state_seq"] = json!(3);
    let (unlinked, last) = (format!("evt:{}", at + 1), last - 1);

    let dir = tempdir().unwrap();
    let trace = write_trace(&dir, &lines);
    let command = edited_policy(|c| c.mcp_servers[0].command = vec!["other-server".to_string()]);
    for candidate in [policy(RECORDED), command] {
        // `compare_edited` has the reader accept the genuine export with exit 0.
        let (bundle, _) = compare_edited(&trace, &candidate);
        for (section, input) in [("faithfulness", ""), ("comparison", "/candidate_input")] {
            let rows = bundle[section]["decisions"].as_array().unwrap();
            let row = rows
                .iter()
                .position(|r| r["event_ref"] == format!("evt:{last}"))
                .unwrap();
            let at = format!("/{section}/decisions/{row}{input}");
            let given = bundle.pointer(&at).unwrap();
            assert_eq!(given["evidence"], json!(["evt:3", "evt:3", unlinked]));
            assert_eq!(given["evidence_total"], 3);

            for older in [false, true] {
                let mut forged = bundle.clone();
                if older {
                    // Without the summary the rules for exports of 0.1.0 apply.
                    let comparison = forged["comparison"].as_object_mut().unwrap();
                    comparison.remove("impact");
                    assert_eq!(inspect(&forged).status.code(), Some(0));
                }
                let given = forged.pointer_mut(&at).unwrap();
                given["evidence"] = json!(["evt:3", unlinked]);
                given["evidence_total"] = json!(2);
                // Exit 3 and an empty standard output.
                let error = refused(&forged);
                assert_eq!(error.len(), 1, "{error:?}");
                assert!(error[0].contains("source evidence differs"), "{error:?}");
            }
        }
    }

    // A decision that cannot be compared lists its reads too, here by the order of the records.
    lines[last + 1]["event"]["recorded"]["state_seq"] = Value::Null;
    let (mut bundle, _) = compare_edited(&write_trace(&dir, &lines), &policy(RECORDED));
    let rows = bundle["faithfulness"]["decisions"].as_array_mut().unwrap();
    let row = rows
        .iter_mut()
        .find(|r| r["event_ref"] == format!("evt:{last}"))
        .unwrap();
    assert_eq!(row["reason"], "incomplete_record");
    assert_eq!(row["evidence"], json!(["evt:3", "evt:3", unlinked]));
    row["evidence"] = json!(["evt:3", unlinked]);
    row["evidence_total"] = json!(2);
    assert!(refused(&bundle)[0].contains("source evidence differs"));
}

#[test]
fn the_redaction_check_takes_only_server_aliases_as_changed_commands() {
    let dir = tempdir().unwrap();
    let command = edited_policy(|c| c.mcp_servers[0].command = vec!["other-server".to_string()]);
    let (mut bundle, _) = compare_edited(&fixture("F5/5001"), &command);
    let path = dir.path().join("bundle.json");
    let mut check = |value: Value| {
        bundle["comparison"]["impact"]["changed_server_commands"] = value;
        fs::write(&path, bundle.to_string()).unwrap();
        let out = redaction_checker(&path);
        let same = reader(&["--check-redaction", path.to_str().unwrap()]);
        assert_eq!((same.status, same.stdout), (out.status, out.stdout.clone()));
        (
            out.status.code(),
            String::from_utf8(out.stdout).unwrap(),
            inspect(&bundle).status.code(),
        )
    };
    for value in [json!([]), json!(["srv:p0"]), json!(["srv:p0", "srv:p12"])] {
        assert_eq!(check(value.clone()).0, Some(0), "{value}");
    }
    for value in [
        json!(["git"]),
        json!(["host:p0"]),
        json!([7]),
        json!(["srv:x0"]),
        json!(["srv:p"]),
        json!(["srv:p0\n"]),
        json!(["srv:p0", "tool:p0.0"]),
        json!([true]),
        json!([null]),
        json!([["srv:p0"]]),
        json!([{"server": "srv:p0"}]),
        json!({"server": "srv:p0"}),
        json!("srv:p0"),
        json!(7),
        Value::Null,
    ] {
        let (code, text, inspected) = check(value.clone());
        assert_eq!(code, Some(5), "{value}");
        assert!(text.contains("changed_server_commands"), "{value}: {text}");
        assert!(text.contains("FAIL (1 problems)"), "{value}: {text}");
        assert_eq!(inspected, Some(2), "{value}");
    }
}

/// Exports of F5/5001 against `candidate`: the current one, and without the summary, which is what
/// TaintLock 0.1.0 writes for it.
fn current_and_older(candidate: &str) -> [Value; 2] {
    let (current, _) = compare_edited(&fixture("F5/5001"), &policy(candidate));
    let mut older = current.clone();
    let comparison = older["comparison"].as_object_mut().unwrap();
    comparison.remove("impact").unwrap();
    assert_eq!(inspect(&older).status.code(), Some(0));
    [current, older]
}

/// Set `key` of the object at `at`, or add it.
fn with(bundle: &Value, at: &str, key: &str, value: Value) -> Value {
    let mut forged = bundle.clone();
    let object = forged.pointer_mut(at).unwrap().as_object_mut().unwrap();
    assert_ne!(object.get(key), Some(&value), "{at} {key}");
    object.insert(key.to_string(), value);
    forged
}

/// Not shown at all, whether the format or a result is wrong.
fn assert_not_shown(bundle: &Value, what: &str) {
    let out = inspect(bundle);
    let error = String::from_utf8(out.stderr).unwrap();
    assert!(
        matches!(out.status.code(), Some(2 | 3)),
        "{what}: {:?} {error}",
        out.status.code()
    );
    assert!(out.stdout.is_empty(), "{what}");
    assert!(!error.is_empty(), "{what}");
}

#[test]
fn a_decision_without_a_result_may_not_name_evidence_for_one() {
    for bundle in current_and_older("shell-deny") {
        let last = "/comparison/decisions/2";
        let row = bundle.pointer(last).unwrap();
        assert_eq!(row["event_ref"], "evt:7");
        assert_eq!(row["reason"], "dependent_on_divergent_path");
        for key in ["candidate_input", "baseline", "candidate", "settings"] {
            assert!(row.get(key).is_none(), "{key}");
            assert_eq!(refused(&with(&bundle, last, key, Value::Null)).len(), 1);
        }
        let invented =
            json!({"evidence": ["evt:99"], "evidence_total": 123, "untrusted_read": true});
        let same = bundle["comparison"]["decisions"][0]["candidate_input"].clone();
        for value in [invented, same, json!({}), json!([]), json!(7)] {
            assert_eq!(
                refused(&with(&bundle, last, "candidate_input", value)),
                ["DISAGREES: evt:7: source evidence without a result to explain"]
            );
        }
        let verdict = json!({"verdict": "allow", "rule": "tier0_local"});
        for key in ["baseline", "candidate"] {
            let error = refused(&with(&bundle, last, key, verdict.clone()));
            assert!(error[0].contains("verdict differs"), "{error:?}");
        }
        // Where there is a result, its evidence is required in exactly this form.
        let first = "/comparison/decisions/0";
        for value in [Value::Null, json!([]), json!(true)] {
            let error = refused(&with(&bundle, first, "candidate_input", value));
            assert!(error[0].contains("gives up on a decision"), "{error:?}");
        }
        let input = format!("{first}/candidate_input");
        let error = refused(&with(&bundle, &input, "reason", Value::Null));
        assert!(error[0].contains("source evidence differs"), "{error:?}");
    }
}

#[test]
fn a_reason_is_there_exactly_if_the_result_is_unknown() {
    let differs = |seq: u64, status: &str| {
        [format!(
            "DISAGREES: evt:{seq}: this reader finds {status}, the bundle says otherwise"
        )]
    };
    for bundle in current_and_older(RECORDED) {
        assert_eq!(bundle["comparison"]["counts"]["unchanged"], 3);
        for (row, seq) in [(0, 2), (1, 6), (2, 7)] {
            let at = format!("/comparison/decisions/{row}");
            assert!(bundle.pointer(&at).unwrap().get("reason").is_none());
            for value in [Value::Null, json!("incomplete_record"), json!(false)] {
                let forged = with(&bundle, &at, "reason", value);
                assert_eq!(refused(&forged), differs(seq, "unchanged"));
            }
            // The first check always has the field. It is null for a decision that was compared.
            let at = format!("/faithfulness/decisions/{row}");
            assert_eq!(bundle.pointer(&at).unwrap()["reason"], Value::Null);
            let forged = with(&bundle, &at, "reason", json!("incomplete_record"));
            assert_eq!(refused(&forged), differs(seq, "match"));
            let mut forged = bundle.clone();
            let object = forged.pointer_mut(&at).unwrap().as_object_mut().unwrap();
            object.remove("reason");
            assert_eq!(refused(&forged), differs(seq, "match"));
        }
    }
    for bundle in current_and_older("shell-deny") {
        let at = "/comparison/decisions/2";
        let forged = with(&bundle, at, "reason", Value::Null);
        assert_eq!(refused(&forged), differs(7, "unknown"));
        let mut forged = bundle.clone();
        let object = forged.pointer_mut(at).unwrap().as_object_mut().unwrap();
        object.remove("reason");
        assert_eq!(refused(&forged), differs(7, "unknown"));
    }
}

#[test]
fn an_older_export_states_what_that_version_says_of_an_unclassified_read() {
    let differs = "DISAGREES: evt:1: whether the read taints under the candidate differs";
    // Version 0.1.0 gave null without a class, false for a trusted read, and for any other whether the
    // record says that the session was not told.
    for (name, class, raises) in [
        ("unclassified-read-same-policy", Value::Null, Value::Null),
        ("unclassified-read", json!("untrusted"), json!(false)),
    ] {
        let bundle = released_export(name);
        let read = &bundle["comparison"]["reads"][0];
        assert_eq!(read["baseline_class"], Value::Null);
        assert_eq!(read["candidate_class"], class);
        assert_eq!(read["candidate_raises"], raises);
        for value in [
            Value::Null,
            json!(true),
            json!(false),
            json!(0),
            json!(7),
            json!("none"),
        ] {
            if value != raises {
                let forged = with(&bundle, "/comparison/reads/0", "candidate_raises", value);
                assert_eq!(refused(&forged), [differs], "{name}");
            }
        }
        // Nor does it help to state another class.
        let mut forged = bundle.clone();
        forged["comparison"]["reads"][0]["candidate_class"] = json!("trusted");
        forged["comparison"]["reads"][0]["candidate_raises"] = json!(false);
        let error = refused(&forged);
        assert_eq!(
            error,
            ["DISAGREES: evt:1: the candidate's class of the read differs"]
        );
    }
    let mut told = released_export("unclassified-read");
    told["events"][1]["event"]["raised_state"] = json!(true);
    assert_eq!(refused(&told), [differs]);
    told["comparison"]["reads"][0]["candidate_raises"] = json!(true);
    assert_eq!(inspect(&told).status.code(), Some(0));
}

#[test]
fn a_boolean_is_no_number_and_a_number_no_boolean() {
    let numbers = |v: &Value| match v.as_u64() {
        Some(0) => Some(json!(false)),
        Some(1) => Some(json!(true)),
        _ => v.as_bool().map(|b| json!(u8::from(b))),
    };
    for bundle in current_and_older(RECORDED) {
        let (mut totals, mut flags) = (BTreeMap::new(), 0);
        for (section, input) in [("faithfulness", ""), ("comparison", "/candidate_input")] {
            for row in 0..3 {
                let at = format!("/{section}/decisions/{row}{input}");
                for (key, value) in bundle.pointer(&at).unwrap().as_object().unwrap() {
                    let Some(other) = numbers(value) else {
                        continue;
                    };
                    let error = refused(&with(&bundle, &at, key, other));
                    if key == "evidence_total" {
                        *totals.entry((section, value.as_u64())).or_insert(0) += 1;
                        assert!(error[0].contains("source evidence differs"), "{error:?}");
                    } else {
                        flags += 1;
                    }
                }
            }
        }
        // Zero and one read, in the first check and in the comparison.
        assert_eq!(totals.len(), 4, "{totals:?}");
        assert!(flags >= 6);
    }

    // The same in what the results are worked out from.
    let [bundle, _] = current_and_older(RECORDED);
    let server = "/baseline_policy/mcp_servers/srv:p0/resource_rules/rule:p0.0";
    for (at, key) in [
        ("", "replay_schema_version"),
        ("/trace/header", "replay_schema_version"),
        ("/trace/header", "chain_verified"),
        ("/trace", "sessions"),
        ("/events/0", "seq"),
        ("/events/1/event", "raised_state"),
        ("/events/1/event", "session_policy"),
        ("/events/2/event", "duplicate_hold"),
        ("/events/2/event/recorded", "state_seq"),
        (server, "order"),
        (server, "resources_read"),
    ] {
        let object = bundle.pointer(at).unwrap();
        let other = numbers(&object[key]).unwrap_or_else(|| panic!("{at} {key}"));
        assert_not_shown(&with(&bundle, at, key, other), &format!("{at} {key}"));
    }
}

#[test]
fn a_field_that_is_null_or_empty_is_not_taken_for_a_missing_one() {
    let [current, older] = current_and_older("shell-deny");
    for bundle in [&current, &older] {
        for (at, key, value) in [
            ("/comparison", "impact", Value::Null),
            ("/comparison", "undetermined_calls", Value::Null),
            ("/comparison", "undetermined_calls", json!([])),
            ("/comparison", "why", Value::Null),
            ("/comparison/reads/0", "reason", Value::Null),
            (
                "/comparison/unrecorded_sink_calls",
                "0",
                json!({"event_ref": "evt:1"}),
            ),
            ("/faithfulness/reads", "attempted_via_vendor_hook", json!(0)),
            (
                "/faithfulness/reads",
                "attempted_via_vendor_hook",
                Value::Null,
            ),
            ("/faithfulness/decisions/0", "candidate_input", Value::Null),
            ("/events/1", "task", Value::Null),
            ("/events/1/event", "hook_call", Value::Null),
            ("/trace/header", "fixture", Value::Null),
        ] {
            let mut forged = bundle.clone();
            match forged.pointer_mut(at).unwrap() {
                Value::Array(rows) => rows.push(value.clone()),
                object => object[key] = value.clone(),
            }
            assert_not_shown(&forged, &format!("{at} {key} {value}"));
        }
    }
    // A comparison is refused for one of two reasons, never without one.
    let none = json!({"status": "refused", "why": null});
    let mut forged = with(&current, "", "comparison", none);
    forged["candidate_policy"] = Value::Null;
    assert!(refused(&forged)[0].contains("refused for another reason"));
}

#[test]
fn the_reader_compares_every_field_of_every_row() {
    // Copies of the record, settings and the candidate's inputs were once taken as given.
    let [current, older] = current_and_older("shell-deny");
    let changed = "/comparison/decisions/1";
    let input = format!("{changed}/candidate_input");
    let first = "/faithfulness/decisions/0";
    for bundle in [&current, &older] {
        assert_eq!(bundle.pointer(changed).unwrap()["status"], "changed");
        for (at, key, value) in [
            (first, "session", json!("session:7")),
            (first, "task", json!("task:7")),
            (first, "sink_kind", Value::Null),
            (first, "expected", json!({"verdict": "deny", "rule": null})),
            (first, "inferred_verdict", json!("allow")),
            (first, "consistent_not_exact", json!(true)),
            (first, "state_seq", json!(7)),
            (first, "untrusted_read", json!(true)),
            (first, "sensitive_read", json!(true)),
            (
                first,
                "after_verdict",
                json!({"human": "held", "effect": "not_recorded"}),
            ),
            (changed, "session", json!("session:7")),
            (changed, "task", json!("task:7")),
            (changed, "settings", json!(["egress.llm_hosts"])),
            (changed, "settings", Value::Null),
            (&input, "sink_kind", json!("local")),
            (&input, "sink_kind", Value::Null),
            (&input, "llm_host", json!(0)),
            (&input, "llm_host", Value::Null),
            (&input, "untrusted_read", json!(1)),
            ("/comparison/reads/1", "candidate_class", json!("trusted")),
        ] {
            let error = refused(&with(bundle, at, key, value));
            assert!(error[0].contains("evt:"), "{at} {key}: {error:?}");
        }
        for (at, key, value) in [
            ("", "label", bundle["limitations"][0].clone()),
            ("", "limitations", json!([])),
            ("/trace/header", "source_format", json!("header")),
            ("/events/1/event", "channel", json!("http ")),
            ("/events/1/event", "classification", json!("sensitive")),
            ("/events/3/event", "source_seq", json!(99)),
            (
                "/baseline_policy/on_untrusted_read",
                "mcp_exec",
                json!("allow"),
            ),
            ("/candidate_policy", "llm_hosts", json!("host:p0")),
        ] {
            assert_not_shown(&with(bundle, at, key, value), &format!("{at} {key}"));
        }
    }

    // A decision that cannot be compared says what replay would give. That is recomputed as well.
    let mut lines = exported("F5/5001");
    let sink = lines
        .iter_mut()
        .find(|l| l["event"]["type"] == "sink_proposal")
        .unwrap();
    sink["event"]["recorded"]["state_seq"] = Value::Null;
    let dir = tempdir().unwrap();
    let (bundle, _) = compare_edited(&write_trace(&dir, &lines), &policy(RECORDED));
    let row = bundle.pointer(first).unwrap();
    assert_eq!(row["outcome"], "insufficient_evidence");
    assert_eq!(row["consistent_not_exact"], true);
    for (key, value) in [
        (
            "actual",
            json!({"verdict": "deny", "rule": "untrusted_sink_deny"}),
        ),
        ("actual", Value::Null),
        ("consistent_not_exact", json!(false)),
        ("consistent_not_exact", json!(1)),
        ("consistent_not_exact", Value::Null),
    ] {
        assert_eq!(refused(&with(&bundle, first, key, value)).len(), 1, "{key}");
    }
}

#[test]
fn an_alias_has_only_ascii_digits() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("bundle.json");
    let [bundle, _] = current_and_older(RECORDED);
    let forged = with(&bundle, "/events/1", "session", json!("session:\u{663}"));
    fs::write(&path, forged.to_string()).unwrap();
    assert_eq!(redaction_checker(&path).status.code(), Some(5));
    assert_not_shown(&forged, "another script");
}

/// The same aliases with leading zeros. Those of a session, a task or an action are only text.
fn padded(lines: &[Value], width: usize) -> Vec<Value> {
    let mut lines = lines.to_vec();
    for line in &mut lines[1..] {
        for key in ["host", "server", "tool", "rule"] {
            let Some(alias) = line["event"][key].as_str() else {
                continue;
            };
            let (kind, numbers) = alias.split_at(alias.find(':').unwrap() + 2);
            let numbers: Vec<String> = numbers
                .split('.')
                .map(|n| format!("{n:0>width$}"))
                .collect();
            line["event"][key] = json!(format!("{kind}{}", numbers.join(".")));
        }
    }
    lines
}

/// Without the events and without what repeats an alias of an event.
fn results(bundle: &Value) -> Value {
    let mut bundle = bundle.clone();
    bundle["events"] = Value::Null;
    for row in bundle["comparison"]["decisions"].as_array_mut().unwrap() {
        row.as_object_mut().unwrap().remove("settings");
    }
    for setting in bundle["comparison"]["changed_settings"]
        .as_array_mut()
        .unwrap()
    {
        setting["supporting_events"] = Value::Null;
    }
    bundle
}

#[test]
fn a_policy_alias_with_leading_zeros_is_the_same_position() {
    use taintlock::config::TaintSinkClass;
    let candidates = [
        policy(RECORDED),
        policy("shell-deny"),
        policy("handbook-untrusted"),
        no_trusted_hosts(),
        issues_as(TaintSinkClass::ExternalWrite, true),
    ];
    let mut kinds = BTreeSet::new();
    for name in ["F5/5001", "F4/4001", "F2/2002", "F7/7001"] {
        let lines = exported(name);
        for candidate in &candidates {
            let dir = tempdir().unwrap();
            let (plain, _) = compare_edited(&write_trace(&dir, &lines), candidate);
            for width in [2, 9] {
                let edited = padded(&lines, width);
                let (bundle, _) = compare_edited(&write_trace(&dir, &edited), candidate);
                assert_eq!(results(&bundle), results(&plain), "{name}");
                for event in bundle["events"].as_array().unwrap() {
                    for key in ["host", "server", "tool", "rule"] {
                        // Repeated as written.
                        if let Some(alias) = event["event"][key].as_str() {
                            let (kind, number) = alias.split_at(alias.find(':').unwrap() + 2);
                            assert!(number.len() >= width && number.starts_with('0'), "{alias}");
                            kinds.insert(kind.to_string());
                        }
                    }
                }
            }
        }
    }
    for kind in ["host:p", "srv:p", "tool:p", "rule:p"] {
        assert!(kinds.contains(kind), "{kind}: {kinds:?}");
    }
}

#[test]
fn a_false_result_or_another_position_is_refused_with_leading_zeros_too() {
    let mut lines = exported("F5/5001");
    let call = lines.iter_mut().find(|l| l["seq"] == 7).unwrap();
    assert_eq!(call["event"]["server"], "srv:p1");
    call["event"]["server"] = json!("srv:p01");
    let dir = tempdir().unwrap();
    let (bundle, _) = compare_edited(&write_trace(&dir, &lines), &policy(RECORDED));
    let input = "/comparison/decisions/2/candidate_input";
    assert_eq!(bundle.pointer(input).unwrap()["sink_kind"], "mcp_exec");
    for kind in [json!("local"), json!("mcp_external_write"), Value::Null] {
        assert!(refused(&with(&bundle, input, "sink_kind", kind))[0].contains("sink kind"));
    }
    for (key, alias) in [
        ("server", "srv:p00"),
        ("server", "srv:p02"),
        ("server", "srv:p10"),
        ("tool", "tool:p01.00"),
        ("tool", "tool:p01.30"),
    ] {
        let forged = with(&bundle, "/events/7/event", key, json!(alias));
        assert!(!refused(&forged).is_empty(), "{alias}");
    }
    // Too many digits, no number, or a sign: TaintLock reads none of these.
    for alias in ["srv:p0000000001", "srv:p", "srv:p+1", "srv:p0x1", "srv:p 1"] {
        let forged = with(&bundle, "/events/7/event", "server", json!(alias));
        assert_eq!(inspect(&forged).status.code(), Some(2), "{alias}");
        let trace = with(&lines[8], "/event", "server", json!(alias));
        let edited = [&lines[..8], &[trace], &lines[9..]].concat();
        let args = ["--policy", &policy_path(RECORDED)];
        let out = replay(&write_trace(&dir, &edited), &args);
        assert_eq!(out.status.code(), Some(1), "{alias}");
    }

    // A session is not a position. The call and its copy are in another one, which has no start.
    let mut lines = exported("F5/5001");
    for line in &mut lines[8..10] {
        line["session"] = json!("session:00");
    }
    let (bundle, _) = compare_edited(&write_trace(&dir, &lines), &policy(RECORDED));
    let row = decision(&bundle, "faithfulness", 7);
    assert_eq!(row["reason"], "session_start_missing");
    assert_eq!(bundle["trace"]["sessions"], 2);
}

#[test]
fn a_tool_number_of_another_server_stands_for_its_name() {
    // Both servers have a tool `read_glossary`, and the call names one server and the other's number.
    let shared = |sink| {
        edited_policy(|c| {
            let mut tool = c.mcp_servers[1].tools["read_glossary"].clone();
            tool.sink = sink;
            c.mcp_servers[0].tools.insert("read_glossary".into(), tool);
        })
    };
    use taintlock::config::TaintSinkClass::{Exec, ExternalWrite};
    let (baseline, candidate) = (shared(Exec), shared(ExternalWrite));
    let dir = tempdir().unwrap();
    let export = |tool: &str| {
        let sha = baseline.decision_policy_sha256().unwrap();
        let mut lines = exported("F5/5001");
        let old = lines[0]["alias_policy_sha256"].clone();
        lines[0]["alias_policy_sha256"] = json!(sha);
        assert_eq!(lines[1]["event"]["policy_sha256"], old);
        lines[1]["event"]["policy_sha256"] = json!(sha);
        lines[8]["event"]["server"] = json!("srv:p00");
        lines[8]["event"]["tool"] = json!(tool);
        let trace = dir.path().join("in");
        fs::create_dir_all(&trace).unwrap();
        let trace = trace.join("trace.jsonl");
        fs::write(&trace, jsonl(&lines)).unwrap();
        let [was, now] = [("was", &baseline), ("now", &candidate)].map(|(name, cfg)| {
            let path = dir.path().join(name);
            fs::write(&path, serde_json::to_string(cfg).unwrap()).unwrap();
            path.to_str().unwrap().to_string()
        });
        let out = dir.path().join("out.json");
        let _ = fs::remove_file(&out);
        let args = [
            "--baseline-policy",
            &was,
            "--candidate-policy",
            &now,
            "--export-redacted",
            out.to_str().unwrap(),
        ];
        assert!(replay(&trace, &args).status.code().is_some());
        assert_reader_accepts(&out);
        serde_json::from_slice::<Value>(&fs::read(&out).unwrap()).unwrap()
    };
    // `read_glossary` of `tracker` is found in `docs`.
    let bundle = export("tool:p01.01");
    let input = "/comparison/decisions/2/candidate_input";
    assert_eq!(bundle["comparison"]["status"], "compared");
    assert_eq!(
        bundle.pointer(input).unwrap()["sink_kind"],
        "mcp_external_write"
    );
    // No tool of `docs` has either class.
    for kind in [json!("mcp_exec"), Value::Null] {
        assert_eq!(refused(&with(&bundle, input, "sink_kind", kind)).len(), 1);
    }
    // `run_job` is not in `docs`, so its default applies, and the record does not fit that.
    let bundle = export("tool:p1.3");
    assert_eq!(bundle["faithfulness"]["status"], "mismatch");
}

/// Move the events from number `from` on up by `by`, and the references to them.
fn moved(lines: &[Value], from: u64, by: u64) -> Vec<Value> {
    let mut lines = lines.to_vec();
    let up = |value: &mut Value| {
        if let Some(seq) = value.as_u64().filter(|seq| *seq >= from) {
            *value = json!(seq + by);
        }
    };
    for line in &mut lines[1..] {
        up(&mut line["seq"]);
        for key in ["of", "source_seq"] {
            if let Some(value) = line["event"].get_mut(key) {
                up(value);
            }
        }
    }
    lines
}

#[test]
fn a_sequence_number_may_be_any_unsigned_64_bit_number() {
    let lines = exported("F5/5001");
    let last = lines.last().unwrap()["seq"].as_u64().unwrap();
    let dir = tempdir().unwrap();
    for (from, by) in [
        (7, 10u64.pow(18)),
        (7, 10u64.pow(19)),
        (3, u64::MAX - last),
        (0, u64::MAX - last),
    ] {
        for candidate in [RECORDED, "shell-deny"] {
            let edited = moved(&lines, from, by);
            let (bundle, _) = compare_edited(&write_trace(&dir, &edited), &policy(candidate));
            let call = format!("evt:{}", 7 + by);
            assert_eq!(bundle["comparison"]["decisions"][2]["event_ref"], call);
            assert_eq!(bundle["comparison"]["decisions_total"], 3);
            // One more or less is another event.
            for seq in [6 + by, 8 + by] {
                let at = "/comparison/decisions/2";
                let forged = with(&bundle, at, "event_ref", json!(format!("evt:{seq}")));
                assert!(!refused(&forged).is_empty());
            }
        }
    }

    // One more than fits is no sequence number, for TaintLock or for the two scripts.
    let text = jsonl(&moved(&lines, 0, u64::MAX - last));
    let more = text.replace(&u64::MAX.to_string(), "18446744073709551616");
    assert_ne!(more, text);
    let trace = write_trace(&dir, &lines);
    fs::write(&trace, more).unwrap();
    let out = replay(&trace, &["--policy", &policy_path(RECORDED)]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(redaction_checker(&trace).status.code(), Some(5));
}

#[test]
fn an_event_reference_is_nothing_but_a_64_bit_number() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("bundle.json");
    let [bundle, _] = current_and_older(RECORDED);
    let check = |value: &str| {
        let at = "/comparison/decisions/0";
        let forged = with(&bundle, at, "event_ref", json!(value));
        fs::write(&path, forged.to_string()).unwrap();
        let inspected = inspect(&forged);
        assert!(inspected.stdout.is_empty());
        (
            redaction_checker(&path).status.code(),
            inspected.status.code(),
        )
    };
    for value in [
        "evt:0",
        "evt:999999999999999999",
        "evt:1000000000000000007",
        "evt:9999999999999999999",
        "evt:10000000000000000000",
        "evt:18446744073709551615",
    ] {
        // Redacted, but not the event of this row.
        assert_eq!(check(value), (Some(0), Some(3)), "{value}");
    }
    for value in [
        "evt:18446744073709551616",
        "evt:99999999999999999999",
        "evt:184467440737095516150",
        "evt:00000000000000000002",
        "evt:02",
        "evt:",
        "evt:-1",
        "evt:+1",
        "evt:1.0",
        "evt:1e18",
        "evt:2\n",
        "evt:\u{662}",
        "evt:/home/fictional",
        "evt:2 fictional",
    ] {
        assert_eq!(check(value), (Some(5), Some(2)), "{value}");
    }
}
