use std::fs;
use std::process::Command;

use tempfile::tempdir;

const ARGUMENT: &str = "fictional-private-preview-argument";

#[test]
fn previews_do_not_start_an_agent_or_disclose_forwarded_arguments() {
    let folder = tempdir().unwrap();
    let policy = folder.path().join("policy.yaml");
    let home = folder.path().join("home");
    fs::create_dir(&home).unwrap();
    let input = include_str!("../profiles/claude-code-apikey.yaml").replace(
        "taint:\n",
        "taint:\n  sensitive_paths: [fictional-private-name]\n",
    );
    fs::write(&policy, input).unwrap();

    let binary = env!("CARGO_BIN_EXE_taintlock");
    let doctor = Command::new(binary)
        .args(["doctor", "--config"])
        .arg(&policy)
        .current_dir(folder.path())
        .env("HOME", &home)
        .output()
        .unwrap();
    let preview = Command::new(binary)
        .args(["wrap", "claude", "--config"])
        .arg(&policy)
        .args(["--dry-run", "--", ARGUMENT])
        .current_dir(folder.path())
        .env("HOME", &home)
        .output()
        .unwrap();

    assert_eq!(preview.status, doctor.status);
    let doctor_out = String::from_utf8(doctor.stdout).unwrap();
    let preview_out = String::from_utf8(preview.stdout).unwrap();
    assert!(doctor_out.starts_with("policy: valid; "));
    assert!(preview_out.starts_with("wrap dry-run: agent=claude"));
    assert!(preview_out.ends_with(&doctor_out));
    assert!(!preview_out.contains(ARGUMENT));
    let preview_stderr = String::from_utf8(preview.stderr).unwrap();
    let doctor_stderr = String::from_utf8(doctor.stderr).unwrap();
    for stderr in [preview_stderr, doctor_stderr] {
        assert!(!stderr.contains(ARGUMENT));
        assert!(!stderr.contains("fictional-private-name"));
        assert_eq!(stderr.matches("reserved and not enforced").count(), 1);
    }
    assert!(!preview_out.contains("ANTHROPIC_API_KEY"));
    assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 2);
}

#[test]
fn invalid_preview_policy_errors_do_not_print_configured_secret_names() {
    const PRIVATE_NAME: &str = "FICTIONAL_PRIVATE_SECRET_NAME";
    let folder = tempdir().unwrap();
    let policy = folder.path().join("invalid.yaml");
    let original = include_str!("../profiles/claude-code-apikey.yaml");
    let (header, rest) = original.split_once("\n    inject:\n").unwrap();
    let (_, trailing) = rest.split_once("\ntaint:\n").unwrap();
    let header = header.replace("ANTHROPIC_API_KEY", PRIVATE_NAME);
    fs::write(
        &policy,
        format!("{header}\n    inject: []\n\ntaint:\n{trailing}"),
    )
    .unwrap();

    let binary = env!("CARGO_BIN_EXE_taintlock");
    let detailed = Command::new(binary)
        .args(["validate", "--config"])
        .arg(&policy)
        .output()
        .unwrap();
    assert!(!detailed.status.success());
    assert!(String::from_utf8(detailed.stderr)
        .unwrap()
        .contains(PRIVATE_NAME));
    for args in [vec!["doctor"], vec!["wrap", "claude", "--dry-run"]] {
        let result = Command::new(binary)
            .args(args)
            .arg("--config")
            .arg(&policy)
            .current_dir(folder.path())
            .env("HOME", folder.path())
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        let stderr = String::from_utf8(result.stderr).unwrap();
        assert!(stderr.contains("could not read or validate the policy"));
        assert!(!stderr.contains(PRIVATE_NAME));
        assert!(!stderr.contains(&*policy.to_string_lossy()));
    }
    assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 1);
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn nested_temp_path_refuses_before_target_or_audit_is_created() {
    #[cfg(target_os = "macos")]
    if !std::path::Path::new("/usr/bin/sandbox-exec").is_file() {
        return;
    }
    let folder = tempdir().unwrap();
    let private_name = "fictional-private-temp-prefix";
    let temp = folder.path().join(private_name).join("nested".repeat(22));
    fs::create_dir_all(&temp).unwrap();
    let home = folder.path().join("home");
    fs::create_dir(&home).unwrap();
    let policy = folder.path().join("policy.yaml");
    let input = include_str!("../profiles/claude-code-apikey.yaml");
    let (start, following) = input.split_once("\nsecrets:\n").unwrap();
    let (_, end) = following.split_once("\ntaint:\n").unwrap();
    fs::write(&policy, format!("{start}\nsecrets: []\n\ntaint:\n{end}")).unwrap();
    let audit = folder.path().join("audit.jsonl");
    let marker = folder.path().join("child-was-started");
    let result = Command::new(env!("CARGO_BIN_EXE_taintlock"))
        .args(["run", "--config"])
        .arg(&policy)
        .arg("--audit")
        .arg(&audit)
        .args([
            "--non-interactive",
            "deny",
            "--timeout-secs",
            "5",
            "--",
            "/bin/sh",
            "-c",
            "printf started > \"$1\"",
            "sh",
        ])
        .arg(&marker)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &home)
        .env("TMPDIR", &temp)
        .current_dir(folder.path())
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert!(stderr.contains("set TMPDIR to a shorter private directory"));
    assert!(!stderr.contains(private_name));
    assert!(!marker.exists());
    assert!(!audit.exists());
    assert_eq!(fs::read_dir(temp).unwrap().count(), 0);
}
