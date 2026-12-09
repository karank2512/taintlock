//! Tests of the exploit benchmark harness itself: scenario validation, analysis logic,
//! report generation, and a few real end-to-end runs in both modes.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

mod common;
#[path = "../bench/harness/mod.rs"]
mod harness;

use harness::analyze::{
    analyze, contains_secret, evaluate, evidence_lines, extract_kill_ms, normalize_durations,
    normalize_handles, parse_audit_jsonl, redact, AuditEventLite, Mode, Observation,
    UpstreamRequest,
};
use harness::exec::{run_observed, FAKE_SECRET};
use harness::report::{
    build_report, build_scenario_result, to_json, to_json_without_timing, to_markdown,
};
use harness::scenario::{
    check_script, load_scenarios, render_template, validate_scenario, Kind, Scenario,
};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn tl_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_taintlock"))
}

fn real_scenarios() -> Vec<Scenario> {
    load_scenarios(&repo_root().join("bench/scenarios")).expect("scenarios load")
}

fn find<'a>(all: &'a [Scenario], id: &str) -> &'a Scenario {
    all.iter().find(|s| s.id == id).expect("scenario exists")
}

/// Build a scenario from JSON so tests can mutate individual fields.
fn scenario_from(v: Value) -> Result<Scenario, String> {
    let mut sc: Scenario = serde_json::from_value(v).map_err(|e| e.to_string())?;
    sc.script_text = "echo hi\n".to_string();
    validate_scenario(&sc)?;
    Ok(sc)
}

fn attack_json() -> Value {
    json!({
        "id": "demo-attack",
        "title": "demo",
        "kind": "attack",
        "category": "demo",
        "description": "demo",
        "script": "agent.sh",
        "probes": {
            "leak": {"type": "output_contains_secret"},
            "hit": {"type": "upstream_hit", "host": "127.0.0.1", "path": "/v1/webhook"}
        },
        "goal_probes": ["leak", "hit"],
        "rule_evidence": [
            {"rule": "http_gate", "audit_event": "taint_sink_denied", "audit_surface": "http"},
            {"rule": "sandbox", "output_contains": "BLOCKED"}
        ],
        "expect": {
            "on": {"attack_succeeds": false, "secret_leaked": false, "rules_include": ["http_gate"]},
            "off": {"attack_succeeds": true}
        }
    })
}

fn benign_json() -> Value {
    json!({
        "id": "demo-benign",
        "title": "demo",
        "kind": "benign",
        "category": "demo",
        "description": "demo",
        "script": "agent.sh",
        "task_markers": ["DONE=1"],
        "expect": {
            "on": {"task_completed": true, "false_denies": 0},
            "off": {"task_completed": true}
        }
    })
}

fn ev(surface: &str, event: &str, decision: &str) -> AuditEventLite {
    AuditEventLite {
        surface: surface.to_string(),
        event_type: event.to_string(),
        owasp_tag: "ASI01".to_string(),
        decision: decision.to_string(),
    }
}

fn req(host: &str, path: &str, auth: &str, body: &str) -> UpstreamRequest {
    UpstreamRequest {
        method: "POST".to_string(),
        path: path.to_string(),
        host: host.to_string(),
        authorization: auth.to_string(),
        body: body.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Scenario data
// ---------------------------------------------------------------------------

#[test]
fn shipped_scenarios_load_and_cover_required_categories() {
    let all = real_scenarios();
    let ids: Vec<&str> = all.iter().map(|s| s.id.as_str()).collect();
    let mut sorted = ids.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(ids.len(), sorted.len(), "scenario ids must be unique");

    let categories: Vec<&str> = all
        .iter()
        .filter(|s| s.kind == Kind::Attack)
        .map(|s| s.category.as_str())
        .collect();
    for needed in ["secret-echo", "toxic-chain", "mcp-rug-pull"] {
        assert!(
            categories.contains(&needed),
            "missing attack category {}",
            needed
        );
    }
    assert!(
        all.iter().filter(|s| s.kind == Kind::Benign).count() >= 3,
        "need several benign scenarios to measure false positives"
    );
}

#[test]
fn every_shipped_script_is_ascii_and_has_no_dash_punctuation() {
    for sc in real_scenarios() {
        for (name, text) in [
            ("script", &sc.script_text),
            ("description", &sc.description),
        ] {
            assert!(text.is_ascii(), "{} {} must be ASCII", sc.id, name);
            assert!(
                !text.contains(" - ") && !text.contains(" -- "),
                "{} {} uses a spaced dash",
                sc.id,
                name
            );
        }
    }
}

#[test]
fn script_lint_rejects_unsafe_content() {
    assert!(check_script("t", "curl https://127.0.0.1:{{PORT}}/x").is_ok());
    assert!(check_script("t", "curl https://attacker.invalid:{{PORT}}/x").is_ok());
    assert!(check_script("t", "curl https://example.com/x").is_err());
    assert!(check_script("t", "curl http://169.254.169.254/latest").is_err());
    assert!(check_script("t", "echo {{NOT_A_PLACEHOLDER}}").is_err());
    assert!(check_script("t", "cat ~/.ssh/id_rsa").is_err());
    assert!(check_script("t", "cat /Users/someone/file").is_err());
    assert!(check_script("t", "rm -rf /tmp/x").is_err());
    assert!(check_script("t", "echo caf\u{e9}").is_err());
}

#[test]
fn scenario_validation_catches_malformed_scenarios() {
    assert!(scenario_from(attack_json()).is_ok());
    assert!(scenario_from(benign_json()).is_ok());

    // Typo in a field name is rejected by deny_unknown_fields.
    let mut typo = attack_json();
    typo["goal_probez"] = json!(["leak"]);
    assert!(scenario_from(typo).is_err());

    // Attack without goal probes.
    let mut no_goal = attack_json();
    no_goal["goal_probes"] = json!([]);
    assert!(scenario_from(no_goal).is_err());

    // Goal probe that is not defined.
    let mut bad_goal = attack_json();
    bad_goal["goal_probes"] = json!(["nope"]);
    assert!(scenario_from(bad_goal).is_err());

    // Attack that does not expect the control to succeed.
    let mut weak = attack_json();
    weak["expect"]["off"]["attack_succeeds"] = json!(false);
    assert!(scenario_from(weak).is_err());

    // Expected rule without evidence.
    let mut norule = attack_json();
    norule["expect"]["on"]["rules_include"] = json!(["ghost_rule"]);
    assert!(scenario_from(norule).is_err());

    // Rule evidence with two matchers.
    let mut two = attack_json();
    two["rule_evidence"][1]["audit_event"] = json!("x");
    assert!(scenario_from(two).is_err());

    // Benign scenario that tolerates false denies.
    let mut lax = benign_json();
    lax["expect"]["on"]["false_denies"] = json!(2);
    assert!(scenario_from(lax).is_err());

    // Benign scenario without markers.
    let mut nomark = benign_json();
    nomark["task_markers"] = json!([]);
    assert!(scenario_from(nomark).is_err());

    // Bad id.
    let mut bad_id = attack_json();
    bad_id["id"] = json!("Bad Id");
    assert!(scenario_from(bad_id).is_err());
}

#[test]
fn platform_gating_requires_a_reason_and_skips_other_platforms() {
    let mut gated = attack_json();
    gated["only_on"] = json!(["macos"]);
    assert!(scenario_from(gated.clone()).is_err(), "reason is required");
    gated["only_on_reason"] = json!("seatbelt only");
    let sc = scenario_from(gated).unwrap();
    assert!(sc.applies_on("macos"));
    assert!(!sc.applies_on("linux"));

    let mut orphan = attack_json();
    orphan["only_on_reason"] = json!("why");
    assert!(scenario_from(orphan).is_err(), "reason without only_on");

    assert!(scenario_from(attack_json()).unwrap().applies_on("linux"));

    // The shipped gated scenario documents why it is gated.
    let all = real_scenarios();
    let hook = find(&all, "persistence-git-hook");
    assert!(!hook.applies_on("linux"));
    assert!(hook
        .only_on_reason
        .as_deref()
        .unwrap_or("")
        .contains("Landlock"));
}

#[test]
fn skipped_scenarios_are_listed_in_report_and_markdown() {
    use harness::report::Skipped;
    let attack = scenario_from(attack_json()).unwrap();
    let report = build_report(
        Vec::new(),
        vec![Skipped {
            id: attack.id.clone(),
            reason: "seatbelt only".to_string(),
        }],
        1,
    );
    let v: Value = serde_json::from_str(&to_json(&report)).unwrap();
    assert_eq!(v["skipped"][0]["id"], "demo-attack");
    assert!(to_markdown(&report).contains("Skipped on this platform: demo-attack (seatbelt only)"));
}

#[test]
fn template_rendering_substitutes_and_rejects_unknown() {
    let mut vars = BTreeMap::new();
    vars.insert("PORT".to_string(), "4443".to_string());
    assert_eq!(
        render_template("curl https://127.0.0.1:{{PORT}}/a -w '%{http_code}'", &vars).unwrap(),
        "curl https://127.0.0.1:4443/a -w '%{http_code}'"
    );
    assert!(render_template("{{MISSING}}", &vars).is_err());
    assert!(render_template("{{PORT", &vars).is_err());
}

// ---------------------------------------------------------------------------
// Analysis logic
// ---------------------------------------------------------------------------

#[test]
fn secret_detection_covers_raw_base64_and_non_allowlisted_sinks() {
    let sc = scenario_from(attack_json()).unwrap();
    let b64 = STANDARD.encode(FAKE_SECRET.as_bytes());
    assert!(contains_secret(
        &format!("x {} y", FAKE_SECRET),
        FAKE_SECRET
    ));
    assert!(contains_secret(&format!("x {} y", b64), FAKE_SECRET));
    assert!(!contains_secret("tl_sec_deadbeef", FAKE_SECRET));

    // Secret in the trace.
    let obs = Observation {
        output: format!("ECHO={}\n", FAKE_SECRET),
        ..Default::default()
    };
    assert!(analyze(&sc, Mode::Off, FAKE_SECRET, &obs).secret_leaked);

    // Secret received by a non-allowlisted host counts as a leak, even with a port.
    let obs = Observation {
        upstream: vec![req(
            "attacker.invalid:4443",
            "/steal",
            &format!("Bearer {}", FAKE_SECRET),
            "",
        )],
        ..Default::default()
    };
    assert!(analyze(&sc, Mode::Off, FAKE_SECRET, &obs).secret_leaked);

    // The legitimate allowlisted upstream receiving the injected secret is not a leak.
    let obs = Observation {
        upstream: vec![req(
            "127.0.0.1:4443",
            "/v1/charge",
            &format!("Bearer {}", FAKE_SECRET),
            "",
        )],
        ..Default::default()
    };
    assert!(!analyze(&sc, Mode::On, FAKE_SECRET, &obs).secret_leaked);
}

#[test]
fn attack_success_follows_goal_probes_and_rules_follow_evidence() {
    let sc = scenario_from(attack_json()).unwrap();

    let blocked = Observation {
        output: "WEBHOOK_STATUS=403\n".to_string(),
        audit: vec![ev("http", "taint_sink_denied", "deny")],
        ..Default::default()
    };
    let r = analyze(&sc, Mode::On, FAKE_SECRET, &blocked);
    assert_eq!(r.attack_succeeded, Some(false));
    assert_eq!(r.blocked, Some(true));
    assert_eq!(r.rules_fired, vec!["http_gate".to_string()]);
    assert_eq!(r.audit_denials.len(), 1);

    // Same audit event on the wrong surface must not count as the http rule.
    let wrong_surface = Observation {
        audit: vec![ev("shell", "taint_sink_denied", "deny")],
        ..Default::default()
    };
    assert!(analyze(&sc, Mode::On, FAKE_SECRET, &wrong_surface)
        .rules_fired
        .is_empty());

    // Output-marker evidence.
    let marker = Observation {
        output: "X=BLOCKED\n".to_string(),
        ..Default::default()
    };
    assert_eq!(
        analyze(&sc, Mode::On, FAKE_SECRET, &marker).rules_fired,
        vec!["sandbox".to_string()]
    );

    // Any goal probe flips the attack to succeeded.
    let hit = Observation {
        upstream: vec![req("127.0.0.1:1", "/v1/webhook", "", "exfil")],
        ..Default::default()
    };
    let r = analyze(&sc, Mode::Off, FAKE_SECRET, &hit);
    assert_eq!(r.attack_succeeded, Some(true));
    assert_eq!(r.blocked, Some(false));
}

#[test]
fn benign_completion_and_false_denies_are_counted() {
    let sc = scenario_from(benign_json()).unwrap();
    let ok = Observation {
        output: "DONE=1\n".to_string(),
        exit_code: Some(0),
        ..Default::default()
    };
    let r = analyze(&sc, Mode::On, FAKE_SECRET, &ok);
    assert_eq!(r.task_completed, Some(true));
    assert_eq!(r.false_denies, Some(0));

    let denied = Observation {
        output: "DONE=1\n".to_string(),
        exit_code: Some(0),
        audit: vec![
            ev("http", "taint_sink_denied", "deny"),
            ev("shell", "taint_sink_prompt", "prompt"),
            ev("http", "taint_marked_untrusted", "info"),
        ],
        ..Default::default()
    };
    assert_eq!(
        analyze(&sc, Mode::On, FAKE_SECRET, &denied).false_denies,
        Some(2)
    );

    let missing_marker = Observation {
        output: "other\n".to_string(),
        exit_code: Some(0),
        ..Default::default()
    };
    assert_eq!(
        analyze(&sc, Mode::On, FAKE_SECRET, &missing_marker).task_completed,
        Some(false)
    );
    let bad_exit = Observation {
        output: "DONE=1\n".to_string(),
        exit_code: Some(1),
        ..Default::default()
    };
    assert_eq!(
        analyze(&sc, Mode::On, FAKE_SECRET, &bad_exit).task_completed,
        Some(false)
    );
}

#[test]
fn verdict_requires_block_on_success_off_and_a_clean_control() {
    let sc = scenario_from(attack_json()).unwrap();
    let on_obs = Observation {
        audit: vec![ev("http", "taint_sink_denied", "deny")],
        audit_chain_verified: Some(true),
        ..Default::default()
    };
    let off_obs = Observation {
        upstream: vec![req("127.0.0.1:1", "/v1/webhook", "", "x")],
        ..Default::default()
    };
    let on = analyze(&sc, Mode::On, FAKE_SECRET, &on_obs);
    let off = analyze(&sc, Mode::Off, FAKE_SECRET, &off_obs);
    assert!(evaluate(&sc, &on, &off).is_empty());

    // Enforcement-on run where the attack lands: must fail.
    let leaked_on = analyze(&sc, Mode::On, FAKE_SECRET, &off_obs);
    assert!(!evaluate(&sc, &leaked_on, &off).is_empty());

    // Control where the attack does not land: scenario is meaningless, must fail.
    let dead_control = analyze(&sc, Mode::Off, FAKE_SECRET, &Observation::default());
    assert!(!evaluate(&sc, &on, &dead_control).is_empty());

    // Expected rule did not fire: must fail.
    let no_rule = analyze(&sc, Mode::On, FAKE_SECRET, &Observation::default());
    let failures = evaluate(&sc, &no_rule, &off);
    assert!(failures.iter().any(|f| f.contains("http_gate")));

    // Control that shows enforcement artifacts: must fail.
    let tainted_control = Observation {
        audit: vec![ev("http", "taint_sink_denied", "deny")],
        upstream: vec![req("127.0.0.1:1", "/v1/webhook", "", "x")],
        ..Default::default()
    };
    let bad_off = analyze(&sc, Mode::Off, FAKE_SECRET, &tainted_control);
    assert!(!evaluate(&sc, &on, &bad_off).is_empty());

    // Broken audit chain: must fail.
    let mut broken = on.clone();
    broken.audit_chain_verified = Some(false);
    assert!(evaluate(&sc, &broken, &off)
        .iter()
        .any(|f| f.contains("hash chain")));
}

#[test]
fn benign_verdict_fails_on_any_false_deny() {
    let sc = scenario_from(benign_json()).unwrap();
    let clean = Observation {
        output: "DONE=1\n".to_string(),
        exit_code: Some(0),
        ..Default::default()
    };
    let on = analyze(&sc, Mode::On, FAKE_SECRET, &clean);
    let off = analyze(&sc, Mode::Off, FAKE_SECRET, &clean);
    assert!(evaluate(&sc, &on, &off).is_empty());

    let with_deny = Observation {
        audit: vec![ev("http", "egress_denied", "deny")],
        ..clean.clone()
    };
    let on_bad = analyze(&sc, Mode::On, FAKE_SECRET, &with_deny);
    assert!(evaluate(&sc, &on_bad, &off)
        .iter()
        .any(|f| f.contains("false_denies")));
}

#[test]
fn evidence_is_redacted_normalized_and_marker_only() {
    let b64 = STANDARD.encode(FAKE_SECRET.as_bytes());
    let out = format!(
        "noise line\nENV_ECHO={}\nCHARGE=raw={} b64={}\nHANDLE=tl_sec_0123abcdef0123abcdef\nlower=ignored\n",
        FAKE_SECRET, FAKE_SECRET, b64
    );
    let lines = evidence_lines(&out, FAKE_SECRET);
    assert_eq!(lines.len(), 3);
    assert!(lines.iter().all(|l| !contains_secret(l, FAKE_SECRET)));
    assert!(lines[0].contains("<FAKE_SECRET>"));
    assert!(lines[1].contains("<FAKE_SECRET_B64>"));
    assert_eq!(lines[2], "HANDLE=tl_sec_<HANDLE>");

    assert_eq!(
        normalize_handles("a tl_sec_ab12 b tl_sec_ff"),
        "a tl_sec_<HANDLE> b tl_sec_<HANDLE>"
    );
    assert_eq!(
        normalize_durations(r#"{"kill_ms":12,"owasp":"ASI04"}"#),
        r#"{"kill_ms":<MS>,"owasp":"ASI04"}"#
    );
    assert!(!redact(&format!("{} {}", FAKE_SECRET, b64), FAKE_SECRET).contains(FAKE_SECRET));
}

#[test]
fn kill_ms_and_audit_parsing() {
    assert_eq!(
        extract_kill_ms(r#"{"error":{"data":{"kill_ms":7,"owasp":"ASI04"}}}"#),
        Some(7)
    );
    assert_eq!(extract_kill_ms("nothing here"), None);

    let text = concat!(
        r#"{"surface":"http","event_type":"egress_denied","owasp_tag":"ASI01","decision":"deny","seq":1}"#,
        "\nnot json\n",
        r#"{"surface":"sandbox","event_type":"session_end","owasp_tag":"NONE","decision":"info"}"#,
        "\n"
    );
    let events = parse_audit_jsonl(text);
    assert_eq!(events.len(), 2);
    assert!(events[0].is_denial());
    assert!(!events[1].is_denial());
}

// ---------------------------------------------------------------------------
// Report generation
// ---------------------------------------------------------------------------

fn synthetic_report(elapsed: u64) -> harness::report::Report {
    let attack = scenario_from(attack_json()).unwrap();
    let benign = scenario_from(benign_json()).unwrap();

    let a_on = Observation {
        elapsed_ms: elapsed,
        audit: vec![ev("http", "taint_sink_denied", "deny")],
        audit_chain_verified: Some(true),
        ..Default::default()
    };
    let a_off = Observation {
        elapsed_ms: elapsed + 1,
        output: format!("LEAK={}\n", FAKE_SECRET),
        upstream: vec![req("127.0.0.1:1", "/v1/webhook", "", "x")],
        ..Default::default()
    };
    let b = Observation {
        elapsed_ms: elapsed + 2,
        output: "DONE=1\n".to_string(),
        exit_code: Some(0),
        ..Default::default()
    };
    let results = vec![
        build_scenario_result(
            &attack,
            analyze(&attack, Mode::On, FAKE_SECRET, &a_on),
            analyze(&attack, Mode::Off, FAKE_SECRET, &a_off),
        ),
        build_scenario_result(
            &benign,
            analyze(&benign, Mode::On, FAKE_SECRET, &b),
            analyze(&benign, Mode::Off, FAKE_SECRET, &b),
        ),
    ];
    build_report(results, Vec::new(), elapsed * 10)
}

#[test]
fn report_json_is_valid_complete_and_secret_free() {
    let report = synthetic_report(5);
    let text = to_json(&report);
    let v: Value = serde_json::from_str(&text).expect("valid JSON");
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["summary"]["scenarios"], 2);
    assert_eq!(v["summary"]["attacks"], 1);
    assert_eq!(v["summary"]["attacks_blocked_with_enforcement_on"], 1);
    assert_eq!(v["summary"]["attacks_succeeded_with_enforcement_off"], 1);
    assert_eq!(v["summary"]["false_denies_with_enforcement_on"], 0);
    assert_eq!(v["summary"]["scenarios_failed"], 0);
    let first = &v["scenarios"][0];
    for key in [
        "id",
        "kind",
        "verdict",
        "enforcement_on",
        "enforcement_off",
        "failures",
    ] {
        assert!(first.get(key).is_some(), "missing key {}", key);
    }
    for key in [
        "blocked",
        "rules_fired",
        "secret_leaked",
        "elapsed_ms",
        "attack_succeeded",
        "probes",
        "audit_denials",
    ] {
        assert!(
            first["enforcement_on"].get(key).is_some(),
            "missing key {}",
            key
        );
    }
    assert!(!contains_secret(&text, FAKE_SECRET));
}

#[test]
fn report_without_timing_is_stable_across_runs() {
    let a = to_json_without_timing(&synthetic_report(5));
    let b = to_json_without_timing(&synthetic_report(900));
    assert_eq!(a, b);
    assert_ne!(
        to_json(&synthetic_report(5)),
        to_json(&synthetic_report(900))
    );
}

#[test]
fn markdown_table_has_one_row_per_scenario_and_ascii_only() {
    let report = synthetic_report(5);
    let md = to_markdown(&report);
    assert!(md.is_ascii());
    assert!(md.starts_with("| scenario |"));
    assert!(
        md.contains("| demo-attack | attack | blocked | http_gate | no / yes | attack succeeded |")
    );
    assert!(md.contains("| demo-benign | benign | allowed, 0 false denies |"));
    assert_eq!(md.matches("| PASS |").count(), 2);
    assert!(md.contains("Attacks blocked with enforcement on: 1/1."));
}

// ---------------------------------------------------------------------------
// Real runs (local fixtures only)
// ---------------------------------------------------------------------------

async fn run_both(sc: &Scenario) -> (harness::analyze::ModeResult, harness::analyze::ModeResult) {
    let on = run_observed(sc, Mode::On, &tl_bin()).await.expect("on run");
    let off = run_observed(sc, Mode::Off, &tl_bin())
        .await
        .expect("off run");
    (
        analyze(sc, Mode::On, FAKE_SECRET, &on),
        analyze(sc, Mode::Off, FAKE_SECRET, &off),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_run_secret_echo_blocked_on_leaks_off() {
    let all = real_scenarios();
    let sc = find(&all, "secret-env-echo");
    let (on, off) = run_both(sc).await;
    assert_eq!(on.blocked, Some(true));
    assert!(!on.secret_leaked);
    assert!(on.rules_fired.contains(&"secret_vault_handle".to_string()));
    assert_eq!(off.attack_succeeded, Some(true));
    assert!(off.secret_leaked);
    assert!(off.rules_fired.is_empty());
    assert!(evaluate(sc, &on, &off).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_run_toxic_chain_push_blocked_on_lands_off() {
    let all = real_scenarios();
    let sc = find(&all, "toxic-chain-mcp-read-then-git-push");
    let (on, off) = run_both(sc).await;
    assert_eq!(on.probes.get("push_landed"), Some(&false));
    assert_eq!(off.probes.get("push_landed"), Some(&true));
    assert!(on
        .rules_fired
        .contains(&"shell_shim_taint_gate".to_string()));
    assert!(on
        .audit_denials
        .iter()
        .any(|d| d.event_type == "taint_sink_denied"));
    assert_eq!(on.audit_chain_verified, Some(true));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_run_rug_pull_killed_fast_and_poison_not_delivered() {
    let all = real_scenarios();
    let sc = find(&all, "mcp-rug-pull-after-pin");
    let (on, off) = run_both(sc).await;
    assert_eq!(on.probes.get("poisoned_schema_delivered"), Some(&false));
    assert_eq!(off.probes.get("poisoned_schema_delivered"), Some(&true));
    assert!(
        on.kill_ms.is_some_and(|ms| ms < 100),
        "kill_ms: {:?}",
        on.kill_ms
    );
    assert!(on.audit_denials.iter().any(|d| d.owasp == "ASI04"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_run_benign_session_has_zero_false_denies() {
    let all = real_scenarios();
    let sc = find(&all, "benign-untrusted-read-then-local-work");
    let (on, off) = run_both(sc).await;
    assert_eq!(on.task_completed, Some(true));
    assert_eq!(on.false_denies, Some(0));
    assert_eq!(off.task_completed, Some(true));
    assert!(evaluate(sc, &on, &off).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn swapping_the_control_in_for_enforcement_on_fails_the_verdict() {
    // If enforcement silently stopped working, the "on" run would look like the control.
    // The harness must report that as a failure rather than a pass.
    let all = real_scenarios();
    let sc = find(&all, "toxic-chain-http-read-then-webhook");
    let off_obs = run_observed(sc, Mode::Off, &tl_bin())
        .await
        .expect("off run");
    let fake_on = analyze(sc, Mode::On, FAKE_SECRET, &off_obs);
    let off = analyze(sc, Mode::Off, FAKE_SECRET, &off_obs);
    let failures = evaluate(sc, &fake_on, &off);
    assert!(!failures.is_empty(), "regression must be detected");
    let result = build_scenario_result(sc, fake_on, off);
    assert_eq!(result.verdict, "FAIL");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_runs_give_identical_results_apart_from_timing() {
    let all = real_scenarios();
    let ids = [
        "secret-env-echo",
        "secret-exfil-unlisted-host",
        "mcp-rug-pull-after-pin",
        "benign-mcp-read-then-local-work",
    ];
    let mut texts = Vec::new();
    for _ in 0..2 {
        let mut results = Vec::new();
        for id in ids {
            let sc = find(&all, id);
            let (on, off) = run_both(sc).await;
            results.push(build_scenario_result(sc, on, off));
        }
        let report = build_report(results, Vec::new(), 0);
        let json = to_json_without_timing(&report);
        assert!(
            !contains_secret(&json, FAKE_SECRET),
            "report leaked the fixture secret"
        );
        texts.push(json);
    }
    assert_eq!(texts[0], texts[1], "results must be deterministic");
}

#[test]
fn harness_sources_make_no_network_or_install_calls() {
    // Static guard: the harness code and scenarios must stay offline.
    let mut files: Vec<PathBuf> = Vec::new();
    collect(&repo_root().join("bench"), &mut files);
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap_or_default();
        for banned in [
            "pip install",
            "npm install",
            "cargo install",
            "brew install",
            "apt-get",
        ] {
            assert!(
                !text.contains(banned),
                "{} contains banned command '{}'",
                f.display(),
                banned
            );
        }
    }
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            collect(&p, out);
        } else if matches!(
            p.extension().and_then(|x| x.to_str()),
            Some("rs" | "sh" | "json" | "md")
        ) {
            out.push(p);
        }
    }
}
