//! Pins the documented behavior of `taint.sensitive_paths`: the field is accepted and
//! validated, but it is reserved and has no enforcement effect. These tests fail if the
//! field starts to change sandbox rules or taint state without the docs being updated.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use tempfile::tempdir;

use taintlock::config::Config;
use taintlock::sandbox::{generate_seatbelt_profile, SandboxSpec};

const FIXTURE_CONTENT: &str = "FIXTURE_LISTED_FILE_CONTENT";

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_taintlock")
}

fn policy_yaml(workspace: &std::path::Path, audit: &std::path::Path, sensitive: &str) -> String {
    format!(
        r#"version: 1
profile:
  name: sensitive-paths-reserved
  auth_mode: api-key
egress:
  intercept_hosts:
    - api.example.test
  tunnel_hosts: []
  llm_hosts: []
secrets: []
taint:
  on_untrusted_read:
    external_write: deny
    mcp_external_write: deny
    mcp_exec: deny
    shell_network_write: prompt
{}  trusted_read_hosts: []
sandbox:
  workspace: "{}"
  deny_read:
    - ~/.ssh
  deny_write:
    - .git/hooks
  allow_oauth_paths: []
mcp_servers: []
audit:
  path: "{}"
  fail_closed: true
"#,
        sensitive,
        workspace.display(),
        audit.display()
    )
}

fn build_spec(cfg: &Config, root: &std::path::Path, workspace: &std::path::Path) -> SandboxSpec {
    let home = root.join("home");
    let tmp = root.join("tmp");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&tmp).unwrap();
    SandboxSpec::from_config(
        cfg,
        workspace,
        &home,
        &tmp,
        18080,
        &tmp.join("ipc.sock"),
        &tmp.join("ca.pem"),
    )
    .expect("spec")
}

#[test]
fn sensitive_paths_are_validated_but_do_not_change_sandbox_rules() {
    let root = tempdir().unwrap();
    let workspace: PathBuf = root.path().join("ws");
    fs::create_dir_all(&workspace).unwrap();
    let audit = root.path().join("audit.jsonl");

    let with_listed = Config::from_yaml_str(&policy_yaml(
        &workspace,
        &audit,
        "  sensitive_paths:\n    - listed-credential.txt\n",
    ))
    .expect("listed config parses");
    let without_listed =
        Config::from_yaml_str(&policy_yaml(&workspace, &audit, "")).expect("plain config parses");
    assert_eq!(with_listed.taint.sensitive_paths, ["listed-credential.txt"]);

    let spec_listed = build_spec(&with_listed, root.path(), &workspace);
    let spec_plain = build_spec(&without_listed, root.path(), &workspace);
    assert_eq!(
        spec_listed, spec_plain,
        "sensitive_paths is reserved and must not alter the resolved sandbox spec"
    );
    let profile = generate_seatbelt_profile(&spec_listed);
    assert!(
        !profile.contains("listed-credential.txt"),
        "sensitive_paths must not appear in the Seatbelt profile"
    );
}

#[test]
fn sensitive_paths_still_reject_empty_and_wildcard_entries() {
    let root = tempdir().unwrap();
    let workspace = root.path().join("ws");
    fs::create_dir_all(&workspace).unwrap();
    let audit = root.path().join("audit.jsonl");
    for bad in ["\"\"", "\"*\"", "\"secrets/*\""] {
        let yaml = policy_yaml(
            &workspace,
            &audit,
            &format!("  sensitive_paths:\n    - {}\n", bad),
        );
        assert!(
            Config::from_yaml_str(&yaml).is_err(),
            "entry {} must be rejected",
            bad
        );
    }
}

#[test]
fn listed_workspace_file_is_still_readable_and_does_not_taint_the_session() {
    let root = tempdir().unwrap();
    let workspace = root.path().join("ws");
    let fake_home = root.path().join("home");
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&fake_home).unwrap();
    let listed = workspace.join("listed-credential.txt");
    let unlisted = workspace.join("unlisted.txt");
    fs::write(&listed, FIXTURE_CONTENT).unwrap();
    fs::write(&unlisted, "UNLISTED_FILE_CONTENT").unwrap();

    let audit = root.path().join("audit.jsonl");
    let cfg_path = root.path().join("taintlock.yaml");
    fs::write(
        &cfg_path,
        policy_yaml(
            &workspace,
            &audit,
            "  sensitive_paths:\n    - listed-credential.txt\n",
        ),
    )
    .unwrap();

    let script = format!("cat '{}' && cat '{}'", listed.display(), unlisted.display());
    let out = Command::new(bin_path())
        .env("HOME", &fake_home)
        .args([
            "run",
            "--non-interactive=deny",
            "--timeout-secs",
            "15",
            "--config",
            cfg_path.to_str().unwrap(),
            "--audit",
            audit.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            &script,
        ])
        .output()
        .expect("spawn taintlock run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "run failed: {} {}", stdout, stderr);
    assert!(stdout.contains(FIXTURE_CONTENT), "listed file unreadable");
    assert!(stdout.contains("UNLISTED_FILE_CONTENT"));
    assert!(
        stderr.contains("taint.sensitive_paths is reserved and not enforced"),
        "expected the reserved-field warning, got: {}",
        stderr
    );

    let log = fs::read_to_string(&audit).expect("read audit log");
    assert!(
        log.contains("session_start"),
        "audit log should record the session: {}",
        log
    );
    assert!(
        !log.contains("taint_marked_sensitive"),
        "reading a listed file must not raise SENSITIVE_READ: {}",
        log
    );
}

#[test]
fn shipped_profiles_and_starter_policies_do_not_list_sensitive_paths() {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for name in [
        "claude-code-apikey.yaml",
        "claude-code-oauth.yaml",
        "codex-cli.yaml",
    ] {
        let cfg = Config::from_file(&repo.join("profiles").join(name)).expect("profile loads");
        assert!(
            cfg.taint.sensitive_paths.is_empty(),
            "{} must not imply protection from a reserved field",
            name
        );
    }
    for yaml in [
        Config::starter_yaml(taintlock::config::AuthMode::ApiKey),
        Config::starter_yaml(taintlock::config::AuthMode::OauthCompat),
        Config::starter_codex_yaml(),
    ] {
        let cfg = Config::from_yaml_str(&yaml).expect("starter parses");
        assert!(cfg.taint.sensitive_paths.is_empty());
    }
}
