use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use portable_pty::{native_pty_system, CommandBuilder, PtySize};
use rustls_pki_types::CertificateDer;
use serde_json::json;

use crate::audit::{AuditDecision, AuditEvent, AuditLogger, AuditSurface, OwaspTag};
use crate::ca::SessionCa;
use crate::config::Config;
use crate::error::{Result, TaintLockError};
use crate::ipc::IpcServer;
use crate::proxy::{ProxyOptions, ProxyServer};
use crate::sandbox::{prepare_sandboxed_command, SandboxSpec};
use crate::scrubber::{ScrubRuleSet, SlidingWindowScrubber};
use crate::shims::{install_session_shims, prepend_shim_dir_to_path, SHIM_DIR_ENV};
use crate::taint::{mint_random_hex_token, ApprovalGate, TaintEngine};
use crate::vault::{HostSecretBackend, SecretBackend, SecretVault};

/// Result returned after executing a confined command inside the PTY redactor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyRunResult {
    pub exit_code: u32,
    pub redacted_secrets: Vec<String>,
}

/// Options for running a full supervised session (`taintlock run`).
pub struct SupervisorRunOptions {
    pub config_dir: PathBuf,
    pub command: Vec<String>,
    pub approval_gate: Arc<dyn ApprovalGate>,
    pub audit_path_override: Option<PathBuf>,
    pub home_dir_override: Option<PathBuf>,
    pub secret_backend: Option<Arc<dyn SecretBackend>>,
    pub timeout: Option<Duration>,
    /// When true, generates temporary per-session PATH shims (`git`, `gh`, `ssh`) inside the
    /// ephemeral session tmpdir without touching host PATH or user directories.
    pub enable_shims: bool,
    /// Optional explicit path to the `taintlock` binary for generated shims (defaults to current_exe).
    pub taintlock_bin_override: Option<PathBuf>,
    /// Optional additional upstream root CA certs (for local loopback integration tests).
    pub upstream_extra_roots: Vec<CertificateDer<'static>>,
}

/// RAII cleanup guard ensuring temporary session directories (CA PEM, Seatbelt/Landlock spec,
/// IPC socket, ephemeral TMPDIR) are always removed when a session ends.
struct SessionDirGuard {
    root: PathBuf,
}

impl SessionDirGuard {
    fn create() -> Result<Self> {
        let token = mint_random_hex_token(8)?;
        let root = env::temp_dir().join(format!("taintlock-sess-{}", token.as_str()));
        fs::create_dir_all(&root).map_err(|err| TaintLockError::io(&root, err))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
                .map_err(|err| TaintLockError::io(&root, err))?;
        }
        Ok(Self { root })
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for SessionDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Execute `program` + `args` inside a real OS PTY while streaming every output byte
/// through `SlidingWindowScrubber` into `output_sink`.
#[allow(clippy::too_many_arguments)]
pub fn run_in_pty_with_scrubber(
    program: &str,
    args: &[String],
    env_set: &[(String, String)],
    env_remove: &[String],
    cwd: &Path,
    scrubber_rules: Arc<ScrubRuleSet>,
    output_sink: &mut dyn Write,
    timeout: Option<Duration>,
) -> Result<PtyRunResult> {
    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(PtySize {
            rows: 24,
            cols: 120,
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|err| TaintLockError::Sandbox(format!("failed to open PTY: {}", err)))?;

    let mut cmd = CommandBuilder::new(program);
    cmd.args(args);
    cmd.cwd(cwd);
    for name in env_remove {
        cmd.env_remove(name);
    }
    for (k, v) in env_set {
        cmd.env(k, v);
    }

    let mut child = pair.slave.spawn_command(cmd).map_err(|err| {
        TaintLockError::Sandbox(format!("failed to spawn '{}' in PTY: {}", program, err))
    })?;
    // Drop the slave handle immediately so the master reader observes EOF on child exit.
    drop(pair.slave);

    let mut reader = pair
        .master
        .try_clone_reader()
        .map_err(|err| TaintLockError::Sandbox(format!("failed to clone PTY reader: {}", err)))?;
    let mut killer = child.clone_killer();
    drop(pair.master);

    // Optional hard timeout watcher that terminates the child if it outlives `timeout`.
    let done_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let timed_out = Arc::new(std::sync::atomic::AtomicBool::new(false));
    if let Some(limit) = timeout {
        let done_clone = Arc::clone(&done_flag);
        let timed_out_clone = Arc::clone(&timed_out);
        std::thread::spawn(move || {
            let deadline = Instant::now() + limit;
            while Instant::now() < deadline {
                if done_clone.load(std::sync::atomic::Ordering::SeqCst) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            if !done_clone.load(std::sync::atomic::Ordering::SeqCst) {
                timed_out_clone.store(true, std::sync::atomic::Ordering::SeqCst);
                let _ = killer.kill();
            }
        });
    }

    let mut scrubber = SlidingWindowScrubber::new(scrubber_rules);
    let mut redacted_secrets = Vec::new();
    let mut buf = [0u8; 4096];

    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let scrubbed = scrubber.push_chunk(&buf[..n]);
                merge_unique(&mut redacted_secrets, scrubbed.redacted_secrets);
                if !scrubbed.bytes.is_empty() {
                    output_sink
                        .write_all(&scrubbed.bytes)
                        .map_err(TaintLockError::io_no_path)?;
                    output_sink.flush().map_err(TaintLockError::io_no_path)?;
                }
            }
            Err(err) => {
                // On Linux, closing the PTY slave causes EIO (errno 5) on the master reader.
                if err.raw_os_error() == Some(5) || err.kind() == io::ErrorKind::BrokenPipe {
                    break;
                }
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
        }
    }

    let tail = scrubber.finish();
    merge_unique(&mut redacted_secrets, tail.redacted_secrets);
    if !tail.bytes.is_empty() {
        output_sink
            .write_all(&tail.bytes)
            .map_err(TaintLockError::io_no_path)?;
        output_sink.flush().map_err(TaintLockError::io_no_path)?;
    }

    let status = child
        .wait()
        .map_err(|err| TaintLockError::Sandbox(format!("failed waiting on PTY child: {}", err)))?;
    done_flag.store(true, std::sync::atomic::Ordering::SeqCst);

    if timed_out.load(std::sync::atomic::Ordering::SeqCst) {
        return Err(TaintLockError::Sandbox(
            "confined child command exceeded execution timeout".to_string(),
        ));
    }

    Ok(PtyRunResult {
        exit_code: status.exit_code(),
        redacted_secrets,
    })
}

/// Orchestrate the full TaintLock local supervisor (`taintlock run`):
/// Vault + Ephemeral CA + Taint Engine + UDS IPC + Selective TLS Proxy +
/// OS Kernel Confinement (Seatbelt/Landlock) + PTY Secret Redactor.
pub async fn run_supervised(
    cfg: &Config,
    options: SupervisorRunOptions,
    output_sink: &mut dyn Write,
) -> Result<PtyRunResult> {
    if options.command.is_empty() {
        return Err(TaintLockError::CliUsage(
            "taintlock run requires a command after --".to_string(),
        ));
    }

    let session_guard = SessionDirGuard::create()?;
    let session_root = session_guard.path();
    let session_tmpdir = session_root.join("tmp");
    fs::create_dir_all(&session_tmpdir).map_err(|err| TaintLockError::io(&session_tmpdir, err))?;

    let session_id = format!("sess_{}", mint_random_hex_token(8)?.as_str());

    let backend: Arc<dyn SecretBackend> = options
        .secret_backend
        .unwrap_or_else(|| Arc::new(HostSecretBackend::new(&options.config_dir)));
    let vault = Arc::new(SecretVault::load_from_config(cfg, backend.as_ref())?);

    let ca = Arc::new(SessionCa::generate()?);
    let ca_pem_path = session_root.join("session-ca.pem");
    ca.write_ca_pem_file(&ca_pem_path)?;

    let audit_path = options.audit_path_override.unwrap_or_else(|| {
        let p = PathBuf::from(&cfg.audit.path);
        if p.is_absolute() {
            p
        } else {
            options.config_dir.join(p)
        }
    });
    let audit = Arc::new(Mutex::new(AuditLogger::open(&audit_path)?));

    let taint = Arc::new(TaintEngine::new(cfg)?);
    let ipc_sock_path = session_tmpdir.join("taintlock.sock");
    let ipc = IpcServer::start(
        &ipc_sock_path,
        Arc::clone(&taint),
        Arc::clone(&options.approval_gate),
        Some(Arc::clone(&audit)),
        &session_id,
    )
    .await?;

    let proxy = ProxyServer::start(
        Arc::new(cfg.clone()),
        Arc::clone(&vault),
        Arc::clone(&ca),
        Some(Arc::clone(&audit)),
        ProxyOptions {
            session_id: session_id.clone(),
            upstream_extra_roots: options.upstream_extra_roots,
            taint: Some(Arc::clone(&taint)),
            approval_gate: Arc::clone(&options.approval_gate),
            ..ProxyOptions::default()
        },
    )
    .await?;

    let home_dir = match options.home_dir_override {
        Some(h) => h,
        None => env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| TaintLockError::Sandbox("HOME environment variable is unset".into()))?,
    };

    let spec = SandboxSpec::from_config(
        cfg,
        &options.config_dir,
        &home_dir,
        &session_tmpdir,
        proxy.local_addr().port(),
        ipc.socket_path(),
        &ca_pem_path,
    )?;

    let prepared = prepare_sandboxed_command(
        &spec,
        session_root,
        &options.command,
        options.taintlock_bin_override.as_deref(),
    )?;

    let mut env_remove: Vec<String> = cfg.secrets.iter().map(|s| s.name.clone()).collect();
    env_remove.push("TAINTLOCK_ADMIN_NONCE".to_string());

    let mut env_set: Vec<(String, String)> = Vec::new();
    // 1. Opaque secret handles only (zero real secret bytes).
    env_set.extend(vault.child_env_handles());
    // 2. Proxy routing variables.
    let proxy_url = proxy.proxy_url();
    for var in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
    ] {
        env_set.push((var.to_string(), proxy_url.clone()));
    }
    env_set.push(("NO_PROXY".to_string(), String::new()));
    env_set.push(("no_proxy".to_string(), String::new()));
    // 3. Ephemeral CA trust env vars (host trust store untouched).
    for (k, v) in SessionCa::child_env_vars(&ca_pem_path) {
        env_set.push((k.to_string(), v));
    }
    // 4. Child-scoped IPC UDS env vars (admin_nonce is never exposed).
    for (k, v) in ipc.child_env_vars() {
        env_set.push((k.to_string(), v));
    }
    // 5. Session paths, optional temp-only PATH shims, and HOME.
    env_set.push((
        "TMPDIR".to_string(),
        spec.tmpdir.to_string_lossy().into_owned(),
    ));
    env_set.push((
        "HOME".to_string(),
        spec.home_dir.to_string_lossy().into_owned(),
    ));
    env_set.push(("TAINTLOCK_SESSION_ID".to_string(), session_id.clone()));

    if options.enable_shims {
        let shim_dir = spec.tmpdir.join("shims");
        let self_bin = match options.taintlock_bin_override {
            Some(p) => p,
            None => env::current_exe().map_err(|err| {
                TaintLockError::Sandbox(format!("failed to resolve taintlock binary: {}", err))
            })?,
        };
        install_session_shims(&shim_dir, &self_bin)?;
        let existing_path = env::var("PATH").ok();
        let new_path = prepend_shim_dir_to_path(&shim_dir, existing_path.as_deref());
        env_set.push(("PATH".to_string(), new_path));
        env_set.push((
            SHIM_DIR_ENV.to_string(),
            shim_dir.to_string_lossy().into_owned(),
        ));
    }

    if let Ok(mut guard) = audit.lock() {
        let _ = guard.append(AuditEvent {
            session_id: session_id.clone(),
            surface: AuditSurface::Sandbox,
            event_type: "session_start".to_string(),
            owasp_tag: OwaspTag::None,
            decision: AuditDecision::Info,
            details: json!({
                "workspace": spec.workspace.to_string_lossy(),
                "proxy_port": spec.proxy_port,
                "secret_count": vault.secret_count()
            }),
            timestamp: None,
        });
    }

    let pty_res = run_in_pty_with_scrubber(
        &prepared.program,
        &prepared.args,
        &env_set,
        &env_remove,
        &spec.workspace,
        vault.scrub_rules(),
        output_sink,
        options.timeout,
    );

    if let Ok(ref res) = pty_res {
        if !res.redacted_secrets.is_empty() {
            if let Ok(mut guard) = audit.lock() {
                let _ = guard.append(AuditEvent {
                    session_id: session_id.clone(),
                    surface: AuditSurface::Shell,
                    event_type: "pty_secret_scrubbed".to_string(),
                    owasp_tag: OwaspTag::Asi02,
                    decision: AuditDecision::Allow,
                    details: json!({"redacted_secrets": res.redacted_secrets}),
                    timestamp: None,
                });
            }
        }
        if let Ok(mut guard) = audit.lock() {
            let _ = guard.append(AuditEvent {
                session_id: session_id.clone(),
                surface: AuditSurface::Sandbox,
                event_type: "session_end".to_string(),
                owasp_tag: OwaspTag::None,
                decision: AuditDecision::Info,
                details: json!({"exit_code": res.exit_code}),
                timestamp: None,
            });
        }
    }

    proxy.shutdown().await;
    ipc.shutdown().await;
    drop(session_guard);

    pty_res
}

fn merge_unique(target: &mut Vec<String>, additions: Vec<String>) {
    for item in additions {
        if !target.contains(&item) {
            target.push(item);
        }
    }
}
