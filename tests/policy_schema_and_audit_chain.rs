//! Policy parsing and local audit persistence only. Configuration strings are inert.

use serde_json::json;
use tempfile::tempdir;

use taintlock::audit::{
    verify_audit_log, AuditDecision, AuditEvent, AuditLogger, AuditSurface, OwaspTag,
};
use taintlock::config::{AuthMode, Config};
use taintlock::error::TaintLockError;
use taintlock::lockfile::sha256_hex;

fn full_valid_yaml() -> String {
    r#"version: 1

profile:
  name: dev-workstation
  auth_mode: api-key

egress:
  intercept_hosts:
    - api.anthropic.com
    - api.stripe.com
    - 127.0.0.1
  tunnel_hosts:
    - crates.io
    - registry.npmjs.org
  llm_hosts:
    - api.anthropic.com

secrets:
  - name: ANTHROPIC_API_KEY
    source:
      type: keychain
      service: taintlock-anthropic
      account: default
    inject:
      - host: api.anthropic.com
        methods:
          - POST
        path_prefix: /v1/
        header: x-api-key
  - name: STRIPE_API_KEY
    source:
      type: env_file
      path: .env.secrets
      key: STRIPE_API_KEY
    inject:
      - host: api.stripe.com
        methods:
          - POST
          - GET
        path_prefix: /v1/charges
        header: Authorization
        prefix: "Bearer "

taint:
  on_untrusted_read:
    external_write: prompt
    mcp_external_write: deny
    mcp_exec: deny
    shell_network_write: prompt
  sensitive_paths:
    - .env
    - .env.local
  trusted_read_hosts:
    - api.anthropic.com

sandbox:
  workspace: "."
  deny_read:
    - ~/.ssh
    - ~/.aws
    - ~/.gnupg
    - ~/.kube
    - ~/.netrc
  deny_write:
    - .git/hooks
    - ~/.zshrc
    - ~/.bashrc
    - ~/Library/LaunchAgents
  allow_oauth_paths: []

mcp_servers:
  - name: github
    command:
      - npx
      - "-y"
      - "@modelcontextprotocol/server-github"
    require_lock: true
    default_source: untrusted
    default_sink: external_write
    tools:
      get_issue:
        source: untrusted
        sink: none
      create_issue_comment:
        source: trusted
        sink: external_write

audit:
  path: .taintlock/audit.jsonl
  fail_closed: true
"#
    .to_string()
}

#[test]
fn schema_01_valid_api_key_starter_config_passes() {
    let yaml = Config::starter_yaml(AuthMode::ApiKey);
    let cfg = Config::from_yaml_str(&yaml).expect("api-key starter config must validate");
    assert_eq!(cfg.version, 1);
    assert_eq!(cfg.profile.auth_mode, AuthMode::ApiKey);
}

#[test]
fn schema_02_valid_oauth_compat_starter_config_passes() {
    let yaml = Config::starter_yaml(AuthMode::OauthCompat);
    let cfg = Config::from_yaml_str(&yaml).expect("oauth-compat starter config must validate");
    assert_eq!(cfg.profile.auth_mode, AuthMode::OauthCompat);
    assert_eq!(cfg.sandbox.allow_oauth_paths, vec!["~/.claude"]);
}

#[test]
fn schema_03_valid_full_config_with_secrets_and_mcp_servers_passes() {
    let cfg = Config::from_yaml_str(&full_valid_yaml()).expect("full valid config must pass");
    assert_eq!(cfg.secrets.len(), 2);
    assert_eq!(cfg.mcp_servers.len(), 1);
}

#[test]
fn schema_04_rejects_empty_config() {
    let err = Config::from_yaml_str("   \n\t  ").expect_err("empty config must fail closed");
    assert!(matches!(err, TaintLockError::ConfigParse(_)));
}

#[test]
fn schema_05_rejects_malformed_yaml_syntax() {
    let broken = "version: 1\nprofile:\n  name: [unterminated\n";
    let err = Config::from_yaml_str(broken).expect_err("malformed YAML must fail closed");
    assert!(matches!(err, TaintLockError::ConfigParse(_)));
}

#[test]
fn schema_06_rejects_unknown_top_level_field() {
    let yaml = format!("{}\nrogue_top_level: true\n", full_valid_yaml());
    let err = Config::from_yaml_str(&yaml).expect_err("unknown top-level field must fail closed");
    assert!(matches!(err, TaintLockError::ConfigParse(_)));
}

#[test]
fn schema_07_rejects_unknown_nested_field() {
    let yaml = full_valid_yaml().replace(
        "  fail_closed: true",
        "  fail_closed: true\n  extra_nested_flag: yes",
    );
    let err = Config::from_yaml_str(&yaml).expect_err("unknown nested field must fail closed");
    assert!(matches!(err, TaintLockError::ConfigParse(_)));
}

#[test]
fn schema_08_rejects_unsupported_config_version() {
    let yaml = full_valid_yaml().replace("version: 1", "version: 99");
    let err = Config::from_yaml_str(&yaml).expect_err("unsupported version must fail closed");
    assert!(matches!(err, TaintLockError::ConfigValidation(_)));
}

#[test]
fn schema_09_rejects_missing_egress_section() {
    let yaml = r#"version: 1
profile:
  name: missing-egress
  auth_mode: api-key
taint:
  on_untrusted_read:
    external_write: deny
    mcp_external_write: deny
    mcp_exec: deny
    shell_network_write: deny
sandbox:
  workspace: "."
  deny_read: ["~/.ssh"]
  deny_write: [".git/hooks"]
audit:
  path: .taintlock/audit.jsonl
  fail_closed: true
"#;
    let err = Config::from_yaml_str(yaml).expect_err("missing egress section must fail closed");
    assert!(matches!(err, TaintLockError::ConfigParse(_)));
}

#[test]
fn schema_10_rejects_empty_egress_allowlists() {
    let yaml = r#"version: 1
profile:
  name: empty-egress
  auth_mode: api-key
egress:
  intercept_hosts: []
  tunnel_hosts: []
  llm_hosts: []
taint:
  on_untrusted_read:
    external_write: deny
    mcp_external_write: deny
    mcp_exec: deny
    shell_network_write: deny
sandbox:
  workspace: "."
  deny_read: ["~/.ssh"]
  deny_write: [".git/hooks"]
audit:
  path: .taintlock/audit.jsonl
  fail_closed: true
"#;
    let err = Config::from_yaml_str(yaml).expect_err("empty egress allowlists must fail closed");
    assert!(matches!(err, TaintLockError::ConfigValidation(_)));
}

#[test]
fn schema_11_rejects_bare_wildcard_egress_host() {
    let yaml = full_valid_yaml().replace("- crates.io", "- \"*\"");
    let err = Config::from_yaml_str(&yaml).expect_err("bare wildcard '*' egress must fail closed");
    assert!(matches!(err, TaintLockError::ConfigValidation(_)));
}

#[test]
fn schema_12_rejects_subdomain_wildcard_egress_host() {
    let yaml = full_valid_yaml().replace("- crates.io", "- \"*.example.com\"");
    let err = Config::from_yaml_str(&yaml).expect_err("subdomain wildcard egress must fail closed");
    assert!(matches!(err, TaintLockError::ConfigValidation(_)));
}

#[test]
fn schema_13_rejects_cidr_and_unspecified_ip_egress_hosts() {
    for bad in ["0.0.0.0/0", "0.0.0.0", "255.255.255.255", "::"] {
        let yaml = full_valid_yaml().replace("- crates.io", &format!("- \"{}\"", bad));
        let err = Config::from_yaml_str(&yaml).unwrap_err();
        assert!(
            matches!(err, TaintLockError::ConfigValidation(_)),
            "expected ConfigValidation for {}",
            bad
        );
    }
}

#[test]
fn schema_14_rejects_scheme_port_and_path_in_egress_host() {
    for bad in [
        "https://crates.io",
        "crates.io:443",
        "crates.io/api",
        "CRATES.IO",
    ] {
        let yaml = full_valid_yaml().replace("- crates.io", &format!("- \"{}\"", bad));
        let err = Config::from_yaml_str(&yaml);
        assert!(
            matches!(err, Err(TaintLockError::ConfigValidation(_))),
            "expected ConfigValidation for {}",
            bad
        );
    }
}

#[test]
fn schema_15_rejects_overlap_between_intercept_and_tunnel_hosts() {
    let yaml = full_valid_yaml().replace("- crates.io", "- api.stripe.com");
    let err = Config::from_yaml_str(&yaml)
        .expect_err("overlapping intercept and tunnel host must fail closed");
    assert!(matches!(err, TaintLockError::ConfigValidation(_)));
}

#[test]
fn schema_16_rejects_llm_host_not_in_intercept_hosts() {
    let yaml = full_valid_yaml().replace(
        "  llm_hosts:\n    - api.anthropic.com",
        "  llm_hosts:\n    - api.openai.com",
    );
    let err = Config::from_yaml_str(&yaml)
        .expect_err("llm_host missing from intercept_hosts must fail closed");
    assert!(matches!(err, TaintLockError::ConfigValidation(_)));
}

#[test]
fn schema_17_rejects_secret_inject_host_not_in_intercept_hosts() {
    let yaml = full_valid_yaml().replace("host: api.stripe.com", "host: crates.io");
    let err = Config::from_yaml_str(&yaml)
        .expect_err("secret bound to tunnel or unlisted host must fail closed");
    assert!(matches!(err, TaintLockError::ConfigValidation(_)));
}

#[test]
fn schema_18_rejects_secret_wildcard_method_and_path_traversal() {
    let wildcard_method = full_valid_yaml().replace("- POST\n          - GET", "- \"*\"");
    assert!(matches!(
        Config::from_yaml_str(&wildcard_method),
        Err(TaintLockError::ConfigValidation(_))
    ));

    let traversal_path =
        full_valid_yaml().replace("path_prefix: /v1/charges", "path_prefix: /v1/../admin");
    assert!(matches!(
        Config::from_yaml_str(&traversal_path),
        Err(TaintLockError::ConfigValidation(_))
    ));

    let wildcard_path = full_valid_yaml().replace("path_prefix: /v1/charges", "path_prefix: /v1/*");
    assert!(matches!(
        Config::from_yaml_str(&wildcard_path),
        Err(TaintLockError::ConfigValidation(_))
    ));
}

#[test]
fn schema_19_rejects_allow_action_on_untrusted_read_tier1_sink() {
    let yaml = full_valid_yaml().replace("external_write: prompt", "external_write: allow");
    let err = Config::from_yaml_str(&yaml)
        .expect_err("allowing Tier 1 sink on untrusted read must fail closed");
    assert!(matches!(err, TaintLockError::ConfigParse(_)));
}

#[test]
fn schema_20_rejects_oauth_paths_in_api_key_mode_and_sensitive_oauth_paths() {
    let in_apikey = full_valid_yaml().replace(
        "allow_oauth_paths: []",
        "allow_oauth_paths: [\"~/.claude\"]",
    );
    assert!(matches!(
        Config::from_yaml_str(&in_apikey),
        Err(TaintLockError::ConfigValidation(_))
    ));

    let sensitive_in_oauth =
        Config::starter_yaml(AuthMode::OauthCompat).replace("- ~/.claude", "- ~/.ssh");
    assert!(matches!(
        Config::from_yaml_str(&sensitive_in_oauth),
        Err(TaintLockError::ConfigValidation(_))
    ));
}

#[test]
fn schema_21_rejects_broad_sandbox_workspace_root_or_home() {
    for bad_ws in ["\"/\"", "\"~\"", "\"~/\""] {
        let yaml = full_valid_yaml().replace("workspace: \".\"", &format!("workspace: {}", bad_ws));
        assert!(
            matches!(
                Config::from_yaml_str(&yaml),
                Err(TaintLockError::ConfigValidation(_))
            ),
            "expected workspace {} to fail closed",
            bad_ws
        );
    }
}

#[test]
fn schema_22_rejects_mcp_server_with_require_lock_false() {
    let yaml = full_valid_yaml().replace("require_lock: true", "require_lock: false");
    let err = Config::from_yaml_str(&yaml)
        .expect_err("disabling MCP schema lockfile pinning must fail closed");
    assert!(matches!(err, TaintLockError::ConfigValidation(_)));
}

#[test]
fn schema_23_rejects_audit_fail_closed_false() {
    let yaml = full_valid_yaml().replace("fail_closed: true", "fail_closed: false");
    let err = Config::from_yaml_str(&yaml).expect_err("audit.fail_closed=false must fail closed");
    assert!(matches!(err, TaintLockError::ConfigValidation(_)));
}

#[test]
fn schema_24_rejects_duplicate_secret_and_mcp_server_names() {
    let dup_secret = full_valid_yaml().replace("name: STRIPE_API_KEY", "name: ANTHROPIC_API_KEY");
    assert!(matches!(
        Config::from_yaml_str(&dup_secret),
        Err(TaintLockError::ConfigValidation(_))
    ));

    let mut cfg = Config::from_yaml_str(&full_valid_yaml()).expect("valid config");
    cfg.mcp_servers.push(cfg.mcp_servers[0].clone());
    assert!(matches!(
        cfg.validate(),
        Err(TaintLockError::ConfigValidation(_))
    ));
}

fn sample_event(event_type: &str, owasp_tag: OwaspTag, decision: AuditDecision) -> AuditEvent {
    AuditEvent {
        session_id: "audit-chain-test".to_string(),
        surface: AuditSurface::Supervisor,
        event_type: event_type.to_string(),
        owasp_tag,
        decision,
        details: json!({"source": "local-test"}),
        timestamp: Some("2026-12-09T15:45:00.000000000Z".to_string()),
    }
}

#[test]
fn audit_logger_writes_verifiable_hash_chain_and_resumes_across_reopen() {
    let dir = tempdir().expect("tempdir");
    let log_path = dir.path().join("audit.jsonl");

    let (r0, r1) = {
        let mut logger = AuditLogger::open(&log_path).expect("open new audit log");
        let r0 = logger
            .append(sample_event(
                "session_start",
                OwaspTag::None,
                AuditDecision::Info,
            ))
            .expect("append r0");
        let r1 = logger
            .append(sample_event(
                "egress_denied",
                OwaspTag::Asi01,
                AuditDecision::Deny,
            ))
            .expect("append r1");
        (r0, r1)
    };

    assert_eq!(r0.seq, 0);
    assert_eq!(r1.seq, 1);
    assert_eq!(r1.prev_hash, r0.entry_hash);

    // Reopen and append a third event; chain must remain valid.
    let r2 = {
        let mut logger = AuditLogger::open(&log_path).expect("reopen valid audit log");
        logger
            .append(sample_event(
                "session_end",
                OwaspTag::Asi04,
                AuditDecision::Kill,
            ))
            .expect("append r2")
    };
    assert_eq!(r2.seq, 2);
    assert_eq!(r2.prev_hash, r1.entry_hash);

    let report = verify_audit_log(&log_path).expect("verify full chain");
    assert_eq!(report.record_count, 3);
    assert_eq!(report.head_hash, Some(r2.entry_hash));
}

fn dummy_batch(mut logger: AuditLogger) {
    for _ in 0..8 {
        logger
            .append(sample_event("fixture", OwaspTag::None, AuditDecision::Info))
            .unwrap();
    }
}

fn assert_batch(path: &std::path::Path) {
    assert_eq!(verify_audit_log(path).unwrap().record_count, 32);
    for (seq, line) in std::fs::read_to_string(path).unwrap().lines().enumerate() {
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(line).unwrap()["seq"],
            seq
        );
    }
}

#[test]
fn concurrent_thread_writers() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("audit");
    let barrier = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                let logger = AuditLogger::open(&path).unwrap();
                barrier.wait();
                dummy_batch(logger);
            });
        }
    });
    assert_batch(&path);
}

#[test]
fn concurrent_process_writers() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::process::{Command, Stdio};
    const CHILD: &str = "TAINTLOCK_TEST_BATCH_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let logger = AuditLogger::open("shared.jsonl").unwrap();
        println!("writer ready");
        std::io::stdout().flush().unwrap();
        std::io::stdin().read_exact(&mut [0]).unwrap();
        dummy_batch(logger);
        return;
    }
    let dir = tempdir().unwrap();
    let mut children: Vec<_> = (0..4)
        .map(|_| {
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "concurrent_process_writers",
                    "--test-threads=1",
                    "--nocapture",
                ])
                .current_dir(dir.path())
                .env(CHILD, "1")
                .stdout(Stdio::piped())
                .stdin(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    // All four processes must observe the same empty chain before any append.
    for child in &mut children {
        assert!(BufReader::new(child.stdout.as_mut().unwrap())
            .lines()
            .any(|line| line.unwrap().ends_with("writer ready")));
    }
    for child in &mut children {
        child.stdin.take().unwrap().write_all(&[1]).unwrap();
    }
    for mut child in children {
        assert!(child.wait().unwrap().success());
    }
    assert_batch(&dir.path().join("shared.jsonl"));
}

#[test]
fn changed_audit_file_fails_closed() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let dir = tempdir().unwrap();
    for change in ["truncate", "corrupt", "replace", "partial"] {
        let path = dir.path().join(change);
        let mut logger = AuditLogger::open(&path).unwrap();
        let event = sample_event("fixture", OwaspTag::None, AuditDecision::Info);
        logger.append(event.clone()).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let mut bytes = std::fs::read(&path).unwrap();
        match change {
            "truncate" => bytes.clear(),
            "corrupt" => bytes[0] = b'!',
            "replace" => std::fs::rename(&path, dir.path().join("previous")).unwrap(),
            _ => bytes.extend_from_slice(b"{"),
        }
        std::fs::write(&path, &bytes).unwrap();
        assert!(logger.append(event).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }
    symlink(dir.path().join("truncate"), dir.path().join("alias")).unwrap();
    assert!(AuditLogger::open(dir.path().join("alias")).is_err());
}

// --- compose mode is opt-in ----------------------------------------------------------------------

/// Text, decision policy and serialised form of the three starters, by SHA-256, as they were before
/// compose mode existed.
const STARTERS: [[&str; 3]; 3] = [
    [
        "43b655b4e7cd47b1986290748046016400558a8cfdcea677bc6599b517d91bb4",
        "6988fde718ea333f07b14091c4cb3e259924f6ec4293785559fd6ff67ded3527",
        "84ac90cbdc4adef085ae2fc717dd2585f8a8bc6b979b8e5a40d0152d24c5cfa0",
    ],
    [
        "117d7aae93f8785242b099e1e5add6c5b6d43617158a8498abafdf7699d31b0e",
        "6988fde718ea333f07b14091c4cb3e259924f6ec4293785559fd6ff67ded3527",
        "6771a4a5978c9ca3b90ec4b553aa51c8577386423010277a685d694b3d9b308e",
    ],
    [
        "8e2f4050ce270ba6fc54700751980627696865667443a7ddb1ed560ce36929bf",
        "1183764a151fd1caf26f32bacaa2ea3ce7ebab1d8e7cea146feaac2264cbd8b6",
        "63451078b0c7f874be099005cb277c81336fb1739525f96cff179babefebb3c6",
    ],
];

fn starters() -> [String; 3] {
    [
        Config::starter_yaml(AuthMode::ApiKey),
        Config::starter_yaml(AuthMode::OauthCompat),
        Config::starter_codex_yaml(),
    ]
}

#[test]
fn starter_policies_and_their_hashes_do_not_change() {
    for (text, [raw, decisions, _]) in starters().iter().zip(STARTERS) {
        assert_eq!(sha256_hex(text.as_bytes()), raw);
        let cfg = Config::from_yaml_str(text).unwrap();
        assert_eq!(cfg.decision_policy_sha256().unwrap(), decisions);
    }
}

#[test]
fn a_policy_without_the_new_keys_serialises_as_before() {
    for (text, [_, _, serialised]) in starters().iter().zip(STARTERS) {
        let cfg = Config::from_yaml_str(text).unwrap();
        let written = serde_yaml::to_string(&cfg).unwrap();
        for key in ["mode:", "shell_hosts", "compose_read_paths"] {
            let named = written.lines().any(|line| line.trim().starts_with(key));
            assert!(!named, "{key} in {written}");
        }
        assert_eq!(sha256_hex(written.as_bytes()), serialised);
        // Naming the defaults says the same as leaving them out.
        let spelled = text
            .replace("egress:\n", "egress:\n  shell_hosts: []\n")
            .replace(
                "sandbox:\n",
                "sandbox:\n  mode: default\n  compose_read_paths: []\n",
            );
        assert_ne!(&spelled, text);
        assert_eq!(Config::from_yaml_str(&spelled).unwrap(), cfg);
    }
}

#[test]
fn the_new_keys_parse_and_validate() {
    let base = full_valid_yaml();
    let with = |hosts: &str, mode: &str, paths: &str| {
        let text = base
            .replace("egress:\n", &format!("egress:\n  shell_hosts: {hosts}\n"))
            .replace(
                "sandbox:\n",
                &format!("sandbox:\n  mode: {mode}\n  compose_read_paths: {paths}\n"),
            );
        Config::from_yaml_str(&text)
    };
    let plain = Config::from_yaml_str(&base).unwrap();
    for mode in ["compose_bwrap", "default"] {
        let cfg = with("[crates.io, 127.0.0.1]", mode, "[/opt/tools, ~/.rustup]").unwrap();
        let written = serde_yaml::to_string(&cfg).unwrap();
        for value in ["- 127.0.0.1", "- /opt/tools", "- ~/.rustup"] {
            assert!(written.contains(value), "{written}");
        }
        let named = written.contains("mode: compose_bwrap");
        assert_eq!(named, mode == "compose_bwrap", "{written}");
        assert_eq!(Config::from_yaml_str(&written).unwrap(), cfg);
        // They decide no sink, so the decision policy is the same one.
        assert_eq!(
            cfg.decision_policy_sha256().unwrap(),
            plain.decision_policy_sha256().unwrap()
        );
    }

    let refused =
        |hosts: &str, mode: &str, paths: &str| with(hosts, mode, paths).unwrap_err().to_string();
    let model = refused("[api.anthropic.com]", "default", "[]");
    let why = "the shell door never serves a model host";
    assert!(model.contains(why), "{model}");
    for hosts in [
        "[\"*.example.com\"]",
        "[crates.io, crates.io]",
        "[\"a:443\"]",
    ] {
        let message = refused(hosts, "default", "[]");
        assert!(message.contains("egress.shell_hosts"), "{message}");
    }
    for path in [
        "/",
        "~",
        "~/",
        "~/../other",
        "/opt/*",
        "~/.ssh",
        "~/.ssh/config",
        "~/.claude",
        "~/.codex/auth.json",
        "~/.config/gh",
        "~/.cargo/credentials.toml",
        "~/.docker/config.json",
    ] {
        let message = refused("[]", "compose_bwrap", &format!("[\"{path}\"]"));
        assert!(message.contains("compose_read_paths"), "{path}: {message}");
    }
    with("[]", "compose_bwrap", "[~/.config/ghostty, ~/.sshx]").unwrap();
    let unknown = refused("[]", "bwrap", "[]");
    assert!(unknown.contains("compose_bwrap"), "{unknown}");
}
