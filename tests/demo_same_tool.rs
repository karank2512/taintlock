//! Defensive functional tests for `taintlock demo --same-tool`.
//!
//! Benign and offline: the built binary runs its own fictional fixture with a deterministic
//! client and a local mock receiver. No network, credentials, accounts or real `gh` are used.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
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

/// Every path below `root`.
fn tree(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(tree(&path));
        }
        out.push(path);
    }
    out
}

/// `dir` exists, and neither the workspace nor a temporary directory contains it.
fn assert_placed_outside(dir: &Path, ws: &Path, tmp: &Path) {
    let dir = fs::canonicalize(dir).unwrap();
    for refused in [ws, tmp, Path::new("/tmp")] {
        let refused = fs::canonicalize(refused).unwrap();
        assert!(!dir.starts_with(&refused), "{dir:?} is inside {refused:?}");
    }
}

#[test]
fn reported_origin_decides_the_outcome() {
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

        // Receipts, pending store and mock sink all sit beside the workspace, never inside it
        // or in a temporary directory. The workspace holds only the policy, README and audit.
        let arm = ws.parent().unwrap();
        for name in ["mock-destination", "pending", "mock-sink"] {
            assert_placed_outside(&arm.join(name), &ws, fx.tmp.path());
        }
        assert_eq!(names(&ws), [".taintlock", "README.md", "taintlock.yaml"]);
        let receipts_file = arm.join("mock-destination/receipts.jsonl");
        assert_eq!(receipts_file.exists(), !held);
        let found: Vec<PathBuf> = tree(arm)
            .into_iter()
            .filter(|p| p.ends_with("receipts.jsonl"))
            .collect();
        if held {
            assert!(found.is_empty());
            // The held record itself is bound to those two directories.
            let id = s["pending"]["pending_id"].as_str().unwrap();
            let proposal = arm.join("pending/records").join(id).join("proposal.json");
            let proposal: Value = serde_json::from_slice(&fs::read(proposal).unwrap()).unwrap();
            for (key, dir) in [
                ("store_root", arm.join("pending")),
                ("sink_root", arm.join("mock-sink")),
                ("workspace_root", ws.clone()),
            ] {
                let bound = proposal["bindings"][key].as_str().unwrap();
                assert_eq!(Path::new(bound), fs::canonicalize(dir).unwrap(), "{key}");
            }
        } else {
            assert_eq!(found, [receipts_file.clone()]);
            let text = fs::read_to_string(&receipts_file).unwrap();
            assert_eq!(text.lines().count(), 1);
            let receipt: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(receipt["schema"], "taintlock.demo-receipt.v1");
            assert_eq!(receipt["simulated"], true);
            assert_eq!(receipt["argv"], s["action"]["argv"]);
        }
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
        "  A: ALLOWED  trusted    README edit kept",
        "  B: HELD     untrusted  README edit kept",
        "  C: HELD     no origin  README edit kept",
        "Result: the reported origin decided the",
        "TaintLock does not verify that report.",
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
fn retained_example_is_redacted_and_opens_as_a_review() {
    let fx = Fixture::new();
    let keep = fx.state.path().join("CANARY-snapshot");
    let keep_arg = keep.to_str().unwrap();
    let out = fx.run(&["demo", "--same-tool", "--json", "--retain", keep_arg]);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());
    let stdout = String::from_utf8(out.stdout).unwrap();
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["ok"], true, "{:#}", report["checks"]);
    assert_eq!(
        report["cleanup"],
        json!({
            "complete": true,
            "redacted_snapshot_retained": true,
            "private_store_retained": false,
        })
    );

    // Four private files and nothing else: no store, audit log, workspace or run directory.
    let files = [
        "comparison.json",
        "handoff.json",
        "handoff.txt",
        "review-bundle.json",
    ];
    assert_eq!(names(&keep), files);
    assert_eq!(names(fx.state.path()), ["CANARY-snapshot", "home"]);
    assert!(names(&fx.state.path().join("home")).is_empty());
    assert!(names(fx.tmp.path()).is_empty());
    let mode = |path: &Path| fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&keep), 0o700);
    for name in files {
        let path = keep.join(name);
        assert!(fs::symlink_metadata(&path).unwrap().is_file());
        assert_eq!(mode(&path), 0o600);
        let text = fs::read_to_string(&path).unwrap();
        for private in [
            "CANARY",
            fx.state.path().to_str().unwrap(),
            fx.tmp.path().to_str().unwrap(),
            env!("CARGO_BIN_EXE_taintlock"),
            env!("CARGO_MANIFEST_DIR"),
            "/home/",
            "/tmp/",
            "/workspace",
            "taintlock-demo/run-",
            "untrusted-origin/",
            "mock-bin",
            "store_root",
            "sink_root",
            "TAINTLOCK_IPC",
            "PRIVATE KEY",
        ] {
            assert!(!text.contains(private), "{private:?} in {name}");
        }
    }
    let read = |name: &str| fs::read_to_string(keep.join(name)).unwrap();
    assert_eq!(read("comparison.json"), stdout);
    assert_eq!(
        serde_json::from_str::<Value>(&read("review-bundle.json")).unwrap(),
        json!({"mode": "redacted_snapshot", "handoff": "handoff.json"})
    );

    // It opens as a read-only review of session B, and nothing can be decided from it.
    let review = fx.stdout(&["review", "--json", "--dir", keep_arg]);
    let review: Value = serde_json::from_str(&review).unwrap();
    assert_eq!(review["view"], "redacted_snapshot");
    assert_eq!(review["read_only"], true);
    assert_eq!(review["status"], "pending");
    assert_eq!(
        review["pending_id"],
        report["sessions"][1]["pending"]["pending_id"]
    );
    let list = fx.run(&["pending", "list", "--pending-dir", keep_arg]);
    assert!(!list.status.success());

    // An existing directory is refused and left as it was.
    let before = files.map(read);
    let again = fx.run(&["demo", "--same-tool", "--retain", keep_arg]);
    assert!(!again.status.success());
    assert!(String::from_utf8_lossy(&again.stderr).contains("does not exist yet"));
    assert_eq!(files.map(read), before);
}

#[test]
fn retained_text_names_no_path_and_works_beside_a_private_store() {
    let fx = Fixture::new();
    let (a, b) = (fx.state.path().join("shared"), fx.state.path().join("own"));
    let (a_arg, b_arg) = (a.to_str().unwrap(), b.to_str().unwrap());
    let text = fx.stdout(&[
        "demo",
        "--same-tool",
        "--retain",
        a_arg,
        "--retain-private-store",
        b_arg,
    ]);
    for expected in [
        "Redacted snapshot of B kept. To open it:",
        "  taintlock review --dir <retained-dir>",
        "PRIVATE session records kept. Never share.",
        "All other files were removed.",
    ] {
        assert!(text.lines().any(|l| l == expected), "{expected:?}\n{text}");
    }
    assert!(!text.contains(fx.state.path().to_str().unwrap()));
    assert!(text.lines().all(|l| l.chars().count() <= 44), "{text}");
    assert_eq!(names(&a).len(), 4);
    for name in names(&a) {
        let text = fs::read_to_string(a.join(name)).unwrap();
        assert!(!text.contains(fx.state.path().to_str().unwrap()));
    }
    assert!(b.join("untrusted-origin/pending").is_dir());
}

#[test]
fn unsupported_layouts_are_refused() {
    let fx = Fixture::new();
    let out = fx.run(&["demo", "--same-tool", "--compact"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot be used with"));
    let inside = fx.tmp.path().join("snapshot");
    let out = fx.run(&["demo", "--same-tool", "--retain", inside.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("outside the temporary directory"));
    assert!(names(fx.tmp.path()).is_empty());
}
