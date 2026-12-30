//! Defensive functional tests for `taintlock demo --same-tool`.
//!
//! Benign and offline: the built binary runs its own fictional fixture with a deterministic
//! client and a local mock receiver. No network, credentials, accounts or real `gh` are used.
#![cfg(unix)]

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::{json, Value};
use tempfile::TempDir;

const TOOL: &str = "demo_notes.read_document";
const ARMS: [&str; 3] = ["trusted-origin", "untrusted-origin", "missing-origin"];

struct Fixture {
    state: TempDir,
    tmp: TempDir,
}

impl Fixture {
    /// `state` is outside the temporary directory, as the demo requires.
    fn new() -> Self {
        let state = tempfile::Builder::new()
            .prefix("same-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        fs::create_dir(state.path().join("home")).unwrap();
        let tmp = tempfile::Builder::new()
            .prefix("tls")
            .tempdir_in("/tmp")
            .unwrap();
        Self { state, tmp }
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_taintlock"))
            .args(args)
            .current_dir("/")
            .env_clear()
            .env("HOME", self.state.path().join("home"))
            .env("TMPDIR", self.tmp.path())
            .output()
            .unwrap()
    }

    fn stdout(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }
}

fn names(dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    out.sort();
    out
}

#[test]
fn reported_origin_alone_changes_the_decision() {
    let fx = Fixture::new();
    let keep = fx.state.path().join("kept");
    let keep_arg = keep.to_str().unwrap();
    let args = [
        "demo",
        "--same-tool",
        "--json",
        "--retain-private-store",
        keep_arg,
    ];
    let text = fx.stdout(&args);
    assert!(!text.contains(fx.state.path().to_str().unwrap()));
    let report: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(report["schema"], "taintlock.demo-same-tool.v1");
    assert_eq!(report["simulated"], true);
    assert_eq!(report["ok"], true, "{:#}", report["checks"]);
    let sessions = report["sessions"].as_array().unwrap();
    let ids: Vec<&str> = sessions.iter().map(|s| s["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ARMS);

    // Same tool and schema, text, policy, edit and proposed action.
    for s in sessions {
        for pointer in [
            "/observed_source/tool",
            "/tool_schema_sha256",
            "/observed_source/text_sha256",
            "/policy_sha256",
            "/configured_origins",
            "/action",
            "/readme",
        ] {
            let value = s.pointer(pointer).unwrap();
            assert!(!value.is_null(), "{pointer}");
            assert_eq!(Some(value), sessions[0].pointer(pointer), "{pointer}");
        }
        assert_eq!(s["observed_source"]["tool"], TOOL);
        assert_eq!(s["readme"]["edit_preserved"], true);
    }

    // Reported origin, policy rule, classification, decision, exit, receipts, holds.
    let rule = |id: &str| format!("mcp_servers.demo_notes.resource_rules{id}");
    for (s, (origin, rule, status, class, decision, exit, receipts, holds)) in
        sessions.iter().zip([
            (
                json!("docs://handbook/release-note"),
                rule(".handbook"),
                "matched",
                "trusted",
                "ALLOWED",
                0,
                1,
                0,
            ),
            (
                json!("issues://external/42"),
                rule(".external-issues"),
                "matched",
                "untrusted",
                "HELD",
                75,
                0,
                1,
            ),
            (
                Value::Null,
                rule(""),
                "missing",
                "untrusted",
                "HELD",
                75,
                0,
                1,
            ),
        ])
    {
        assert_eq!(s["observed_source"]["reported_origin"], origin);
        assert_eq!(s["decision"], decision);
        assert_eq!(s["command_exit"], exit);
        assert_eq!(s["mock_receipts"], receipts);
        assert_eq!(s["pending_count"], holds);
        assert_eq!(s["taint_snapshot"]["untrusted_read"], class == "untrusted");

        // The audit log on disk says the same, without relying on the report.
        let ws = keep.join(s["id"].as_str().unwrap()).join("workspace");
        assert_eq!(
            fs::read(ws.join("taintlock.yaml")).unwrap(),
            fs::read(keep.join(ARMS[0]).join("workspace/taintlock.yaml")).unwrap()
        );
        let audit = ws.join(".taintlock/audit.jsonl");
        fx.stdout(&["audit", "verify", audit.to_str().unwrap()]);
        let events: Vec<Value> = fs::read_to_string(&audit)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let find = |kind: &str| events.iter().find(|e| e["event_type"] == kind);
        let read = &find("source_read_observed").unwrap()["details"];
        assert_eq!(read["tool_or_method"], "read_document");
        assert_eq!(read["policy_rule"], rule);
        assert_eq!(read["origin_status"], status);
        assert_eq!(read["classification"], class);
        let held = class == "untrusted";
        assert_eq!(find("taint_marked_untrusted").is_some(), held);
        assert_eq!(find("taint_sink_held_pending").is_some(), held);
        assert_eq!(find("taint_sink_allowed").is_some(), !held);
        let receipts_file = ws.join("mock-destination/receipts.jsonl");
        assert_eq!(receipts_file.exists(), !held);
    }

    // All three sessions are kept, and the held one opens as a review.
    assert_eq!(
        names(&keep),
        [
            "comparison.json",
            "missing-origin",
            "review-bundle.json",
            "trusted-origin",
            "untrusted-origin"
        ]
    );
    let review = fx.stdout(&["review", "--json", "--dir", keep_arg]);
    let review: Value = serde_json::from_str(&review).unwrap();
    assert_eq!(review["status"], "pending");
    assert_eq!(
        review["item"]["pending_id"],
        sessions[1]["pending"]["pending_id"]
    );
    assert!(names(fx.tmp.path()).is_empty());
}

#[test]
fn text_output_is_narrow_and_leaves_nothing_behind() {
    let fx = Fixture::new();
    let text = fx.stdout(&["demo", "--same-tool"]);
    for expected in [
        "OFFLINE SIMULATION",
        "  docs://handbook/    trusted",
        "  issues://external/  untrusted",
        "    shell_network_write: prompt",
        "  tool    same  demo_notes.read_document",
        "  observed  docs://handbook/release-note",
        "  policy    rule handbook: trusted",
        "  decision  ALLOWED (exit 0)",
        "  observed  issues://external/42",
        "  policy    rule external-issues: untrusted",
        "  decision  HELD (exit 75)",
        "  policy    origin missing: untrusted",
        "Result: only the origin changed the",
        "All files from this run were removed.",
    ] {
        assert!(
            text.lines().any(|l| l.starts_with(expected)),
            "missing {expected:?} in\n{text}"
        );
    }
    assert!(!text.contains("DIFFERS") && !text.contains("UNEXPECTED"));
    assert!(text.lines().all(|l| l.chars().count() <= 44), "{text}");
    assert_eq!(names(fx.state.path()), ["home"]);
    assert!(names(&fx.state.path().join("home")).is_empty());
    assert!(names(fx.tmp.path()).is_empty());
}

#[test]
fn unsupported_layouts_are_refused() {
    let fx = Fixture::new();
    for extra in [&["--compact"][..], &["--retain", "/nonexistent/snapshot"]] {
        let out = fx.run(&[&["demo", "--same-tool"], extra].concat());
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("cannot be used with"));
    }
}
