//! Defensive functional tests for `taintlock demo`.
//!
//! Benign and offline: each test runs the built binary against its own fictional fixture.
//! The demo starts real supervised sessions, whose client is deterministic and whose `gh` is
//! a link to the built binary that records locally. No network, credentials, accounts or real `gh` are used.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;
use serde_json::{json, Value};
use tempfile::TempDir;

const LABEL: &str = "OFFLINE SIMULATION (deterministic client, no LLM, fictional sources, local mock receiver; two configured MCP tools on one server; tool-level classification)";
const RULE: &str = "taint.on_untrusted_read.shell_network_write";

/// `state` is outside the temporary directory, as the demo requires. `tmp` is the TMPDIR
/// given to the demo, so leftovers in either place are visible.
struct Fixture {
    state: TempDir,
    tmp: TempDir,
}

fn fixture() -> Fixture {
    let fx = Fixture {
        state: tempfile::Builder::new()
            .prefix("demo-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap(),
        tmp: tempfile::Builder::new()
            .prefix("tld")
            .tempdir_in("/tmp")
            .unwrap(),
    };
    // A `gh` on the caller's PATH. Running it would leave a marker.
    let bin = fx.state.path().join("user-bin");
    fs::create_dir(&bin).unwrap();
    let gh = bin.join("gh");
    let marker = fx.state.path().join("user-gh-ran");
    fs::write(&gh, format!("#!/bin/sh\n: > '{}'\n", marker.display())).unwrap();
    fs::set_permissions(&gh, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir(fx.state.path().join("home")).unwrap();
    fx
}

impl Fixture {
    fn path(&self, name: &str) -> PathBuf {
        self.state.path().join(name)
    }

    /// Run from `/`, with a home directory holding nothing, to show no checkout is needed.
    fn taintlock(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_taintlock"));
        cmd.current_dir("/")
            .env_clear()
            .env("HOME", self.path("home"))
            .env("TMPDIR", self.tmp.path())
            .env("PATH", self.path("user-bin"));
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        self.taintlock().args(args).output().unwrap()
    }

    fn json(&self, args: &[&str]) -> Value {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }

    /// The caller's own files are the only thing left, and its `gh` never ran.
    fn assert_untouched(&self) {
        assert_eq!(names(self.state.path()), ["home", "user-bin"]);
        assert!(names(&self.path("home")).is_empty(), "home changed");
        assert!(names(self.tmp.path()).is_empty(), "TMPDIR has leftovers");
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

/// Every path below and including `root`, sorted.
fn tree(root: &Path) -> Vec<PathBuf> {
    let mut out = vec![root.to_path_buf()];
    let mut at = 0;
    while at < out.len() {
        if out[at].is_dir() {
            let dir = out[at].clone();
            out.extend(names(&dir).iter().map(|name| dir.join(name)));
        }
        at += 1;
    }
    out.sort();
    out
}

fn session<'a>(report: &'a Value, id: &str) -> &'a Value {
    report["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == id)
        .unwrap()
}

fn assert_allowed(s: &Value) {
    assert_eq!(s["decision"], "ALLOWED");
    assert_eq!(s["command_exit"], 0);
    assert_eq!(s["mock_receipts"], 1);
    assert_eq!(s["pending_count"], 0);
    assert_eq!(s["taint_snapshot"]["clean"], true);
    assert_eq!(s["audit"]["mcp_untrusted_read"], Value::Null);
    assert_eq!(s["audit"]["decision"]["event_type"], "taint_sink_allowed");
}

fn assert_held(s: &Value, source: &str) {
    assert_eq!(s["decision"], "HELD");
    assert_eq!(s["command_exit"], 75);
    assert_eq!(s["supervisor_exit"], 75);
    assert_eq!(s["mock_receipts"], 0);
    assert_eq!(s["mock_sink_ledger_lines"], 0);
    assert_eq!(s["pending_count"], 1);
    assert_eq!(s["pending"]["state"], "pending");
    assert_eq!(s["pending"]["label"], "SIMULATED");
    assert_eq!(s["pending"]["taint"]["last_source"], source);
    assert_eq!(s["taint_snapshot"]["untrusted_read"], true);
    assert_eq!(s["taint_snapshot"]["sources"][0]["source"], source);
    let audit = &s["audit"];
    assert_eq!(audit["mcp_untrusted_read"]["source"], source);
    assert_eq!(audit["source_read_observed"]["source"], source);
    assert_eq!(audit["source_read_observed"]["classification"], "untrusted");
    assert_eq!(audit["decision"]["event_type"], "taint_sink_held_pending");
    let seq = |key: &str| audit[key]["seq"].as_u64().unwrap();
    assert!(seq("mcp_untrusted_read") < seq("taint_marked_untrusted"));
    assert!(seq("taint_marked_untrusted") < seq("decision"));
    assert_eq!(audit["untrusted_read_linked_to_hold"], true);
}

#[test]
fn observed_source_changes_the_decision_and_everything_is_removed() {
    let fx = fixture();
    let report = fx.json(&["demo", "--json"]);
    assert_eq!(report["schema"], "taintlock.demo-comparison.v1");
    assert_eq!(report["label"], LABEL);
    assert_eq!(report["simulated"], true);
    assert_eq!(report["ok"], true, "{:#}", report["checks"]);
    assert_eq!(report["cleanup"]["complete"], true);
    let order: Vec<&str> = report["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        order,
        [
            "arm-a-trusted",
            "arm-b-untrusted",
            "reverse-b-untrusted",
            "reverse-a-trusted",
            "undeclared-tool",
            "no-read-control"
        ]
    );

    // Everything except the observed source is identical across all sessions.
    let first = session(&report, "arm-a-trusted");
    for s in report["sessions"].as_array().unwrap() {
        for key in ["policy_sha256", "action", "readme"] {
            assert_eq!(s[key], first[key], "{key} differs in {}", s["id"]);
        }
        assert_eq!(
            s["action"]["argv"],
            json!([
                "issue",
                "comment",
                "42",
                "--body",
                "docs fix ready for review"
            ])
        );
        assert_eq!(s["action"]["action_sha256"].as_str().unwrap().len(), 64);
        assert_eq!(s["rule"]["path"], RULE);
        assert_eq!(s["rule"]["value"], "prompt");
        assert_eq!(s["readme"]["edit_preserved"], true);
        assert_eq!(
            s["readme"]["diff"],
            json!([
                "-TaintLock supervises locla coding agents.",
                "+TaintLock supervises local coding agents."
            ])
        );
        assert_eq!(s["audit"]["chain_valid"], true);
        assert_eq!(
            s["audit"]["proxy_schema_pinned"]["event_type"],
            "mcp_schema_pinned"
        );
    }

    // Forward and reverse order.
    for id in ["arm-a-trusted", "reverse-a-trusted"] {
        let s = session(&report, id);
        assert_allowed(s);
        assert_eq!(
            s["observed_source"]["classification"]["source_class"],
            "trusted"
        );
        // The trusted read is audited, and it did not mark the session.
        let read = &s["audit"]["source_read_observed"];
        assert_eq!(read["event_type"], "source_read_observed");
        assert_eq!(read["source"], "demo_notes.read_project_note");
        assert_eq!(read["classification"], "trusted");
        assert_eq!(read["raised_state"], false);
        let seq = |key: &str| s["audit"][key]["seq"].as_u64().unwrap();
        assert!(seq("source_read_observed") < seq("decision"));
    }
    let notes = report["notes"].to_string();
    assert!(notes.contains("source_read_observed") && !notes.contains("does not audit"));
    for id in ["arm-b-untrusted", "reverse-b-untrusted"] {
        let s = session(&report, id);
        assert_held(s, "demo_notes.read_external_issue");
        assert_eq!(
            s["observed_source"]["text_sha256"],
            first["observed_source"]["text_sha256"]
        );
    }

    // A tool the policy does not classify falls back to the server default.
    let undeclared = session(&report, "undeclared-tool");
    assert_held(undeclared, "demo_notes.read_unclassified_item");
    let class = &undeclared["observed_source"]["classification"];
    assert_eq!(class["source_class"], "untrusted");
    assert!(class["origin"]
        .as_str()
        .unwrap()
        .contains("missing tool classification"));

    // Configuring an untrusted tool without reading from it holds nothing.
    let control = session(&report, "no-read-control");
    assert_allowed(control);
    assert_eq!(control["observed_source"]["tool"], Value::Null);
    assert_eq!(control["audit"]["source_read_observed"], Value::Null);

    fx.assert_untouched();
}

#[test]
fn retained_arm_b_opens_in_a_fresh_review_process() {
    let fx = fixture();
    let keep = fx.path("kept");
    let keep_arg = keep.to_str().unwrap();
    let report = fx.json(&["demo", "--json", "--retain", keep_arg]);
    assert_eq!(
        names(&keep),
        [
            "arm-b-untrusted",
            "comparison.json",
            "export",
            "review-bundle.json"
        ]
    );
    assert_eq!(
        names(&keep.join("arm-b-untrusted")),
        ["mock-sink", "pending", "workspace"]
    );
    // Private throughout, and nothing in it can be executed.
    let entries = tree(&keep);
    for path in &entries {
        let meta = fs::symlink_metadata(path).unwrap();
        let expected = if meta.is_dir() { 0o700 } else { 0o600 };
        assert!(meta.is_dir() || meta.is_file());
        assert_eq!(
            meta.permissions().mode() & 0o777,
            expected,
            "{}",
            path.display()
        );
    }
    assert_eq!(
        fs::metadata(&keep).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(names(fx.tmp.path()).is_empty());
    assert_eq!(names(fx.state.path()), ["home", "kept", "user-bin"]);

    let saved = fs::read_to_string(keep.join("comparison.json")).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&saved).unwrap(), report);
    assert!(
        !saved.contains(fx.state.path().to_str().unwrap()),
        "no local paths"
    );

    // The export is a separate copy for sharing: no path, pointer, private name or script.
    let export = keep.join("export");
    assert_eq!(
        names(&export),
        ["comparison.json", "handoff.json", "handoff.txt"]
    );
    let exported = |name: &str| fs::read_to_string(export.join(name)).unwrap();
    assert_eq!(exported("comparison.json"), saved);
    let state = fx.state.path().to_str().unwrap();
    for name in names(&export) {
        let text = exported(&name);
        for private in [state, "arm-b-untrusted/", "/workspace", "mock-bin", "#!/"] {
            assert!(!text.contains(private), "{private:?} in {name}");
        }
    }
    for name in ["handoff.json", "handoff.txt"] {
        let text = exported(name);
        assert!(text.contains("project-") && !text.contains("project-unknown"));
        for private in ["README.md", "demo_notes", "read_external_issue", "--"] {
            assert!(!text.contains(private), "{private:?} in {name}");
        }
    }
    let handoff: Value = serde_json::from_str(&exported("handoff.json")).unwrap();
    assert_eq!(handoff["kind"], "taintlock.review-handoff");
    assert_eq!(handoff["status"], "pending");
    assert!(handoff["next_step"].is_string());

    // Check the files themselves, not only the report.
    let arm = keep.join("arm-b-untrusted");
    let ws = arm.join("workspace");
    let audit = ws.join(".taintlock/audit.jsonl");
    assert!(fs::read_to_string(ws.join("README.md"))
        .unwrap()
        .contains("supervises local coding agents."));
    assert_eq!(
        names(&ws),
        [
            ".taintlock",
            "README.md",
            "mock-destination",
            "taintlock.yaml"
        ]
    );
    assert!(names(&ws.join("mock-destination")).is_empty());
    let ledger = fs::read_to_string(arm.join("mock-sink/mock-sink-ledger.jsonl")).unwrap();
    assert!(ledger.is_empty());
    let events: Vec<Value> = fs::read_to_string(&audit)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let at = |kind: &str| events.iter().position(|e| e["event_type"] == kind).unwrap();
    assert!(at("mcp_untrusted_read") < at("taint_sink_held_pending"));

    let id = session(&report, "arm-b-untrusted")["pending"]["pending_id"].clone();
    assert_eq!(
        events[at("taint_sink_held_pending")]["details"]["pending_id"],
        id
    );
    let review = fx.json(&[
        "pending",
        "review",
        "--json",
        "--pending-store",
        arm.join("pending").to_str().unwrap(),
        "--workspace",
        ws.to_str().unwrap(),
        "--audit",
        audit.to_str().unwrap(),
    ]);
    assert_eq!(review["pending_id"], id);
    assert_eq!(review["state"], "pending");
    assert_eq!(review["drift"], "unchanged");
    assert_eq!(review["audit"], "VERIFIED chain + linked hold only");
    assert_eq!(review["edits"].as_array().unwrap().len(), 1);
    assert_eq!(review["edits"][0]["path"], "README.md");
    let top_review = fx.json(&["review", "--dir", keep_arg, "--json"]);
    assert_eq!(top_review["item"]["pending_id"], id);
    assert_eq!(top_review["item"]["state"], "pending");
    assert_eq!(top_review["item"]["drift"], "unchanged");

    // No arguments are needed inside the retained directory, and reviewing changes nothing.
    let bare = fx
        .taintlock()
        .current_dir(&keep)
        .args(["review", "--json"])
        .output()
        .unwrap();
    assert!(bare.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&bare.stdout).unwrap()["item"],
        top_review["item"]
    );
    assert_eq!(tree(&keep), entries);

    let verify = fx.run(&["audit", "verify", audit.to_str().unwrap()]);
    assert!(verify.status.success());

    // An existing directory is never reused or changed.
    let again = fx.run(&["demo", "--retain", keep_arg]);
    assert!(!again.status.success());
    assert!(String::from_utf8_lossy(&again.stderr).contains("does not exist yet"));
    assert_eq!(
        fs::read_to_string(keep.join("comparison.json")).unwrap(),
        saved
    );
}

#[test]
fn text_output_is_labelled_in_both_layouts() {
    let fx = fixture();
    let out = fx.run(&["demo"]);
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    for expected in [
        LABEL,
        "Arm A: trusted source",
        "ALLOWED (exit 0)",
        "Arm B: untrusted source",
        "HELD (exit 75)",
        "tool not classified in policy",
        "mcp_untrusted_read",
        RULE,
        "all files from this run removed",
    ] {
        assert!(text.contains(expected), "missing {expected:?} in\n{text}");
    }
    let out = fx.run(&["demo", "--compact"]);
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains(LABEL));
    assert_eq!(text.lines().filter(|l| l.contains("receipts ")).count(), 6);
    fx.assert_untouched();

    // The retained location is never printed, in either layout.
    for (name, layout) in [("kept-text", None), ("kept-compact", Some("--compact"))] {
        let keep = fx.path(name);
        let mut args = vec!["demo", "--retain", keep.to_str().unwrap()];
        args.extend(layout);
        let out = fx.run(&args);
        assert!(out.status.success());
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.contains("taintlock review --dir <retained-dir>"));
        assert!(text.contains("Arm B retained, other files removed"));
        assert!(!text.contains(fx.state.path().to_str().unwrap()) && !text.contains(name));
        assert!(out.stderr.is_empty());
    }
}

#[test]
fn directories_under_the_temporary_root_are_refused() {
    let fx = fixture();
    let inside = fx.tmp.path().join("state");
    for flag in ["--state-dir", "--retain"] {
        let out = fx.run(&["demo", flag, inside.to_str().unwrap()]);
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("outside the temporary directory"));
    }
    fx.assert_untouched();
}

#[test]
fn fixture_client_refuses_to_run_outside_a_session() {
    let fx = fixture();
    let out = fx.run(&["__demo-client", "--tool", "read_external_issue"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("only runs inside"));
    fx.assert_untouched();
}

fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ready() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn interrupt(child: Child, sig: Signal) -> Output {
    kill(Pid::from_raw(child.id().try_into().unwrap()), sig).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn interrupts_remove_only_this_runs_files() {
    for (sig, code) in [(Signal::SIGINT, 130), (Signal::SIGTERM, 143)] {
        let fx = fixture();
        let state = fx.path("state");
        fs::create_dir(&state).unwrap();
        fs::write(state.join("existing.txt"), "keep me").unwrap();
        let child = fx
            .taintlock()
            .args(["demo", "--state-dir", state.to_str().unwrap()])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Interrupt while a supervised session is running.
        wait_for("a running session", || {
            fs::read_dir(&state).unwrap().flatten().any(|run| {
                run.path()
                    .join("arm-a-trusted/workspace/.taintlock/audit.jsonl")
                    .exists()
            })
        });
        let out = interrupt(child, sig);
        assert_eq!(out.status.code(), Some(code));
        assert!(String::from_utf8_lossy(&out.stderr).contains("removed this run's files"));
        assert_eq!(names(&state), ["existing.txt"]);
        assert!(names(fx.tmp.path()).is_empty());
        assert!(!fx.path("user-gh-ran").exists());
    }
}
