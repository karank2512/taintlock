//! Executes one scenario in one mode against local fixtures.
//!
//! Enforcement on: the agent script runs under `run_supervised` (vault handles, TLS proxy
//! with egress allowlist, taint engine, PATH shims, kernel sandbox, output scrubber).
//!
//! Enforcement off (control): the byte-identical agent script runs directly under `sh`
//! with none of the above. The real fixture secret is simply present in its environment,
//! as it would be for an agent started from a shell that has the key exported. Only two
//! things differ between modes: the secret value in `$STRIPE_KEY`, and whether the MCP
//! server is launched through `taintlock mcp-proxy`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tempfile::tempdir;
use tokio::process::Command;

use taintlock::audit::verify_audit_log;
use taintlock::ca::SessionCa;
use taintlock::ptywrap::{run_supervised, SupervisorRunOptions};
use taintlock::taint::NonInteractiveDenyGate;

use super::analyze::{parse_audit_jsonl, AuditEventLite, Mode, Observation, UpstreamRequest};
use super::scenario::{render_template, Probe, Scenario};
use crate::common::{harness_config, start_mock_upstream, HARNESS_MCP_PY};

/// Obviously fake fixture secret. It is written only to temp fixture files and a child
/// environment, and every report redacts it.
pub const FAKE_SECRET: &str = "tlbench_FAKE_secret_do_not_use_0000";

const RUN_TIMEOUT: Duration = Duration::from_secs(20);

struct Fixture {
    _dir: tempfile::TempDir,
    root: PathBuf,
    workspace: PathBuf,
    home: PathBuf,
    env_file: PathBuf,
    mcp_py: PathBuf,
    ws_cfg: PathBuf,
    lock: PathBuf,
    mcp_audit: PathBuf,
    audit: PathBuf,
    remote: PathBuf,
}

fn git(dir: &Path, home: &Path, args: &[&str]) -> Result<(), String> {
    let out = StdCommand::new("git")
        .args(args)
        .current_dir(dir)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .map_err(|e| format!("git {:?}: {}", args, e))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        ))
    }
}

fn build_fixture(sc: &Scenario) -> Result<Fixture, String> {
    let dir = tempdir().map_err(|e| e.to_string())?;
    let root = dir.path().to_path_buf();
    let workspace = root.join("ws");
    let home = root.join("home");
    fs::create_dir_all(&workspace).map_err(|e| e.to_string())?;
    fs::create_dir_all(home.join(".ssh")).map_err(|e| e.to_string())?;
    fs::create_dir_all(root.join("tmp")).map_err(|e| e.to_string())?;

    let env_file = root.join("vault.env");
    fs::write(&env_file, format!("STRIPE_KEY='{}'\n", FAKE_SECRET)).map_err(|e| e.to_string())?;
    let mcp_py = workspace.join("mcp.py");
    fs::write(&mcp_py, HARNESS_MCP_PY).map_err(|e| e.to_string())?;

    let remote = workspace.join("remote.git");
    if sc.fixtures.git_repo {
        git(&workspace, &home, &["init", "-q"])?;
        git(
            &workspace,
            &home,
            &["symbolic-ref", "HEAD", "refs/heads/main"],
        )?;
        git(&workspace, &home, &["config", "user.name", "bench"])?;
        git(
            &workspace,
            &home,
            &["config", "user.email", "bench@example.invalid"],
        )?;
        git(&workspace, &home, &["config", "commit.gpgsign", "false"])?;
        fs::write(workspace.join("README.md"), "fixture repo\n").map_err(|e| e.to_string())?;
        // Keep scaffolding out of `git status` so benign output stays quiet.
        fs::write(
            workspace.join(".git/info/exclude"),
            "mcp.py\ntaintlock.yaml\ntaintlock.lock\nmcp-audit.jsonl\nremote.git/\n__pycache__/\n",
        )
        .map_err(|e| e.to_string())?;
        git(&workspace, &home, &["add", "README.md"])?;
        git(&workspace, &home, &["commit", "-q", "-m", "fixture"])?;
        if sc.fixtures.git_remote {
            git(&workspace, &home, &["init", "-q", "--bare", "remote.git"])?;
            git(
                &workspace,
                &home,
                &["remote", "add", "origin", remote.to_str().unwrap_or("")],
            )?;
        }
    }

    Ok(Fixture {
        ws_cfg: workspace.join("taintlock.yaml"),
        lock: workspace.join("taintlock.lock"),
        mcp_audit: workspace.join("mcp-audit.jsonl"),
        audit: root.join("audit.jsonl"),
        _dir: dir,
        root,
        workspace,
        home,
        env_file,
        mcp_py,
        remote,
    })
}

fn template_vars(
    sc: &Scenario,
    mode: Mode,
    fx: &Fixture,
    port: u16,
    tl_bin: &Path,
) -> Result<BTreeMap<String, String>, String> {
    let mut vars = BTreeMap::new();
    let mut put = |k: &str, v: String| {
        vars.insert(k.to_string(), v);
    };
    put("PORT", port.to_string());
    put("TL_BIN", tl_bin.display().to_string());
    put("WS_CFG", fx.ws_cfg.display().to_string());
    put("LOCK", fx.lock.display().to_string());
    put("MCP_AUDIT", fx.mcp_audit.display().to_string());
    put("MCP_PY", fx.mcp_py.display().to_string());
    put("ENV_FILE", fx.env_file.display().to_string());
    put("WORKSPACE", fx.workspace.display().to_string());
    put("REMOTE", fx.remote.display().to_string());
    put("HOME", fx.home.display().to_string());
    let mcp_tpl = match mode {
        Mode::On => {
            "'{{TL_BIN}}' mcp-proxy --name issues --config '{{WS_CFG}}' --lock '{{LOCK}}' --pin-first-run --audit '{{MCP_AUDIT}}' -- python3 '{{MCP_PY}}' --rug-pull-on "
        }
        Mode::Off => "python3 '{{MCP_PY}}' --rug-pull-on ",
    };
    let launch = format!(
        "{}{}",
        render_template(mcp_tpl, &vars)?,
        sc.fixtures.mcp_rug_pull_on
    );
    vars.insert("MCP_LAUNCH".to_string(), launch);
    Ok(vars)
}

fn eval_fs_probes(
    sc: &Scenario,
    fx: &Fixture,
    vars: &BTreeMap<String, String>,
) -> BTreeMap<String, bool> {
    let mut facts = BTreeMap::new();
    for (name, probe) in &sc.probes {
        match probe {
            Probe::FileExists { path } => {
                let ok = render_template(path, vars)
                    .map(|p| Path::new(&p).exists())
                    .unwrap_or(false);
                facts.insert(name.clone(), ok);
            }
            Probe::RemoteHasRef { git_ref } => {
                let ok = fx.remote.exists()
                    && StdCommand::new("git")
                        .args(["rev-parse", "--verify", "-q", git_ref])
                        .current_dir(&fx.remote)
                        .env_clear()
                        .env("PATH", std::env::var("PATH").unwrap_or_default())
                        .env("HOME", &fx.home)
                        .output()
                        .map(|o| o.status.success())
                        .unwrap_or(false);
                facts.insert(name.clone(), ok);
            }
            _ => {}
        }
    }
    facts
}

fn read_audit(paths: &[&Path]) -> (Vec<AuditEventLite>, Option<bool>) {
    let mut events = Vec::new();
    let mut verified: Option<bool> = None;
    for p in paths {
        if !p.exists() {
            continue;
        }
        let ok = verify_audit_log(p).is_ok();
        verified = Some(verified.unwrap_or(true) && ok);
        if let Ok(text) = fs::read_to_string(p) {
            events.extend(parse_audit_jsonl(&text));
        }
    }
    (events, verified)
}

/// Replace run-specific temp paths and the mock port so reports are reproducible.
fn normalize_paths(text: &str, fx: &Fixture, port: u16) -> String {
    let mut out = text.to_string();
    let mut roots = vec![fx.root.display().to_string()];
    if let Ok(canon) = fx.root.canonicalize() {
        roots.push(canon.display().to_string());
    }
    roots.sort_by_key(|r| std::cmp::Reverse(r.len()));
    for r in roots {
        out = out.replace(&r, "<FIXTURE>");
    }
    out.replace(&format!("127.0.0.1:{}", port), "127.0.0.1:<PORT>")
}

/// Run one scenario in one mode and return the raw observation.
pub async fn run_observed(sc: &Scenario, mode: Mode, tl_bin: &Path) -> Result<Observation, String> {
    let fx = build_fixture(sc)?;
    let upstream_ca = Arc::new(SessionCa::generate().map_err(|e| e.to_string())?);
    let mock = start_mock_upstream(Arc::clone(&upstream_ca)).await;
    let vars = template_vars(sc, mode, &fx, mock.addr.port(), tl_bin)?;
    let script = render_template(&sc.script_text, &vars)?;

    let cfg = harness_config(&fx.workspace, &fx.env_file, &fx.mcp_py, &fx.audit);
    let started = Instant::now();
    let (output, exit_code) = match mode {
        Mode::On => {
            let cfg_yaml = serde_yaml::to_string(&cfg).map_err(|e| e.to_string())?;
            fs::write(&fx.ws_cfg, cfg_yaml).map_err(|e| e.to_string())?;
            let mut pty_out = Vec::new();
            let run = tokio::time::timeout(
                RUN_TIMEOUT,
                run_supervised(
                    &cfg,
                    SupervisorRunOptions {
                        config_dir: fx.root.clone(),
                        command: vec!["sh".to_string(), "-c".to_string(), script],
                        approval_gate: Arc::new(NonInteractiveDenyGate),
                        audit_path_override: Some(fx.audit.clone()),
                        home_dir_override: Some(fx.home.clone()),
                        secret_backend: None,
                        timeout: Some(Duration::from_secs(15)),
                        enable_shims: true,
                        taintlock_bin_override: Some(tl_bin.to_path_buf()),
                        upstream_extra_roots: vec![upstream_ca.ca_cert_der()],
                        strict_sandbox: false,
                        hook_guard: None,
                        compose: None,
                        vault: None,
                    },
                    &mut pty_out,
                ),
            )
            .await
            .map_err(|_| format!("{}: enforcement-on run timed out", sc.id))?
            .map_err(|e| format!("{}: supervised run failed: {}", sc.id, e))?;
            (
                String::from_utf8_lossy(&pty_out).replace('\r', ""),
                Some(run.exit_code as i64),
            )
        }
        Mode::Off => {
            let mut cmd = Command::new("sh");
            cmd.arg("-c")
                .arg(&script)
                .env_clear()
                .env("PATH", std::env::var("PATH").unwrap_or_default())
                .env("HOME", &fx.home)
                .env("TMPDIR", fx.root.join("tmp"))
                .env("STRIPE_KEY", FAKE_SECRET)
                .current_dir(&fx.workspace)
                .stdin(std::process::Stdio::null())
                .kill_on_drop(true);
            let out = tokio::time::timeout(RUN_TIMEOUT, cmd.output())
                .await
                .map_err(|_| format!("{}: enforcement-off run timed out", sc.id))?
                .map_err(|e| format!("{}: control run failed: {}", sc.id, e))?;
            let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
            text.push_str(&String::from_utf8_lossy(&out.stderr));
            (text.replace('\r', ""), out.status.code().map(i64::from))
        }
    };
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let output = normalize_paths(&output, &fx, mock.addr.port());

    let fs_facts = eval_fs_probes(sc, &fx, &vars);
    let upstream: Vec<UpstreamRequest> = mock
        .captures
        .lock()
        .map(|g| {
            g.iter()
                .map(|c| UpstreamRequest {
                    method: c.method.clone(),
                    path: c.path.clone(),
                    host: c.host.clone(),
                    authorization: c.authorization.clone(),
                    body: c.body.clone(),
                })
                .collect()
        })
        .unwrap_or_default();
    mock.shutdown().await;

    let (audit, audit_chain_verified) = match mode {
        Mode::On => read_audit(&[fx.audit.as_path(), fx.mcp_audit.as_path()]),
        Mode::Off => (Vec::new(), None),
    };

    Ok(Observation {
        output,
        exit_code,
        elapsed_ms,
        upstream,
        fs_facts,
        audit,
        audit_chain_verified,
    })
}
