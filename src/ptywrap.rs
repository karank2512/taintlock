use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use portable_pty::{native_pty_system, ChildKiller, CommandBuilder, PtySize};
use rustls_pki_types::CertificateDer;
use serde_json::{json, Value};

use crate::audit::{
    absolute, checked_audit_path, AuditDecision, AuditEvent, AuditLogger, AuditRedactor,
    AuditSurface, OwaspTag,
};
use crate::ca::SessionCa;
use crate::claude_config::{self, CONFIG_DIR_ENV};
use crate::compose::{
    self, ComposeOptions, ComposePlan, ComposeSession, Confinement, SessionParts,
};
use crate::config::{Config, SandboxMode, TaintSinkAction};
use crate::error::{Result, TaintLockError};
use crate::hook_guard::{HookGuard, HookGuardOptions, HookLaunch, REMOVED_ENV};
use crate::hook_policy::{HookVendor, INCOMPLETE_EVENT, INVALIDATED_EVENT, VERIFIED_EVENT};
use crate::hook_selftest::SelfTest;
use crate::ipc::{IpcHandle, IpcServer, IPC_SOCK_ENV, IPC_TOKEN_ENV, SESSION_ID_ENV};
use crate::proxy::{ProxyHandle, ProxyOptions, ProxyServer};
use crate::sandbox::{
    checked_workspace, resolve_canonical_path, take_launcher_warning, SandboxSpec,
};
use crate::scrubber::{ScrubRuleSet, SlidingWindowScrubber};
use crate::shims::{install_session_shims, prepend_shim_dir_to_path, SHIM_DIR_ENV};
use crate::taint::{
    mint_random_hex_token, ApprovalGate, GateClosure, TaintEngine, EVALUATOR_VERSION,
};
use crate::vault::{HostSecretBackend, SecretBackend, SecretVault};
use crate::vault_env::{Readable, ScrubbedGate, VaultLaunch, VaultPlan, VaultSession};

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
    /// Refuse to start under partial or absent kernel confinement. Implied by `hook_guard`.
    pub strict_sandbox: bool,
    /// Require verified vendor hooks and a session start receipt.
    pub hook_guard: Option<HookGuardOptions>,
    /// Compose mode instead of the platform's confinement. `None` follows the policy.
    pub compose: Option<ComposeOptions>,
    /// Start a secretless session. Required if the policy turns vault mode on.
    pub vault: Option<VaultLaunch>,
}

/// How often a guarded session checks its hook configuration and gates.
const GUARD_INTERVAL: Duration = Duration::from_millis(200);

// The names below `TMPDIR` are short because the address of a Unix socket holds 103 bytes on macOS,
// and the temporary directory that macOS gives every user already takes 56 of them.
const SESSION_DIR_PREFIX: &str = "tl-";
/// Random bytes in the name of a session directory, written as twice as many hex digits.
const SESSION_DIR_TOKEN_BYTES: usize = 8;
const SESSION_SOCKET: &str = "ipc.sock";
/// The socket of the hook self-test, which lies next to the session's own.
const SELF_TEST_SOCKET: &str = "try.sock";
// The path of the session socket is checked before anything is created, so it stands for both.
const _: () = assert!(SELF_TEST_SOCKET.len() == SESSION_SOCKET.len());

/// The longest socket path that every supported platform accepts.
pub(crate) const MAX_SOCKET_PATH: usize = 103;
/// Bytes that a session appends to `TMPDIR` for its socket: `/tl-<16 hex digits>/tmp/ipc.sock`.
pub(crate) const SOCKET_SUFFIX_LEN: usize = 1
    + SESSION_DIR_PREFIX.len()
    + 2 * SESSION_DIR_TOKEN_BYTES
    + "/tmp/".len()
    + SESSION_SOCKET.len();

/// Return the supervisor socket path inside the temporary session directory.
fn session_ipc_socket_path(root: &Path) -> PathBuf {
    root.join("tmp").join(SESSION_SOCKET)
}

/// Return the path of the self-test's socket. It is reached through the same directory names as the
/// session's own, because the name of `TMPDIR` can be shorter than what its links lead to.
pub(crate) fn self_test_socket_path(root: &Path) -> PathBuf {
    root.join("tmp").join(SELF_TEST_SOCKET)
}

fn check_session_ipc_path(root: &Path) -> Result<()> {
    #[cfg(unix)]
    std::os::unix::net::SocketAddr::from_pathname(session_ipc_socket_path(root)).map_err(|_| {
        TaintLockError::Ipc(
            "the temporary directory cannot hold a session socket; set TMPDIR to a shorter private directory"
                .to_string(),
        )
    })?;
    Ok(())
}

struct SessionDirGuard {
    root: PathBuf,
}

impl SessionDirGuard {
    /// Make a private session directory in `base`, unless a socket in it would have no address.
    fn create_in(base: &Path) -> Result<Self> {
        let token = mint_random_hex_token(SESSION_DIR_TOKEN_BYTES)?;
        let root = base.join(format!("{SESSION_DIR_PREFIX}{}", token.as_str()));
        check_session_ipc_path(&root)?;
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
    run_in_pty_internal(
        program,
        args,
        env_set,
        env_remove,
        false,
        cwd,
        scrubber_rules,
        |chunk| {
            output_sink
                .write_all(chunk)
                .map_err(TaintLockError::io_no_path)?;
            output_sink.flush().map_err(TaintLockError::io_no_path)
        },
        timeout,
        None,
    )
}

struct OwnedChild {
    killer: Box<dyn ChildKiller + Send + Sync>,
    pid: Option<u32>,
}

type SharedChildKiller = Arc<Mutex<Option<OwnedChild>>>;

#[allow(clippy::too_many_arguments)]
fn run_in_pty_internal<F>(
    program: &str,
    args: &[String],
    env_set: &[(String, String)],
    env_remove: &[String],
    env_clear: bool,
    cwd: &Path,
    scrubber_rules: Arc<ScrubRuleSet>,
    mut on_chunk: F,
    timeout: Option<Duration>,
    external_killer: Option<SharedChildKiller>,
) -> Result<PtyRunResult>
where
    F: FnMut(&[u8]) -> Result<()>,
{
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
    if env_clear {
        cmd.env_clear();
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
    if let Some(ref slot) = external_killer {
        if let Ok(mut guard) = slot.lock() {
            *guard = Some(OwnedChild {
                killer: child.clone_killer(),
                pid: child.process_id(),
            });
        }
    }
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
                    on_chunk(&scrubbed.bytes)?;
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
        on_chunk(&tail.bytes)?;
    }

    let status = child
        .wait()
        .map_err(|err| TaintLockError::Sandbox(format!("failed waiting on PTY child: {}", err)))?;
    done_flag.store(true, std::sync::atomic::Ordering::SeqCst);
    if let Some(ref slot) = external_killer {
        if let Ok(mut guard) = slot.lock() {
            *guard = None;
        }
    }

    if timed_out.load(std::sync::atomic::Ordering::SeqCst) {
        return Err(TaintLockError::ChildTimeout);
    }

    Ok(PtyRunResult {
        exit_code: status.exit_code(),
        redacted_secrets,
    })
}

/// What a session does about `shell_network_write`, as planned before it starts. Whether the
/// vendor kept to its hooks is only judged at the end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShellEnforcement {
    /// The hooks refuse every shell call that the pinned vendor reports.
    Denied,
    /// The shims ask about the programs they cover, if those are found through `PATH`.
    PathShimsPartial,
    /// The vendor's own sandbox confines the shell, and one listener decides about its network.
    ComposeSandbox,
    None,
}

impl ShellEnforcement {
    /// The plan of a session in the default mode or in compose mode.
    pub(crate) fn for_mode(
        compose: bool,
        policy: TaintSinkAction,
        hooks: Option<(HookVendor, HookLaunch)>,
        enable_shims: bool,
    ) -> Result<Self> {
        if !compose {
            return Self::plan(policy, hooks, enable_shims);
        }
        ComposePlan::check(hooks, enable_shims)?;
        Ok(Self::ComposeSandbox)
    }

    /// Refuse a `deny` that this launch could not keep. Only a hook sees a shell call before it
    /// runs, and only the pinned program is known to be the one that registered it. An approval
    /// mode answers questions that come up later, so it makes no difference here.
    pub(crate) fn plan(
        policy: TaintSinkAction,
        hooks: Option<(HookVendor, HookLaunch)>,
        enable_shims: bool,
    ) -> Result<Self> {
        let unkept = |why: &str| {
            Err(TaintLockError::Hook(format!(
                "the policy says `shell_network_write: deny`; {why}; the command was not started"
            )))
        };
        match (policy, hooks) {
            (TaintSinkAction::Prompt, _) if enable_shims => Ok(Self::PathShimsPartial),
            (TaintSinkAction::Prompt, _) => Ok(Self::None),
            // The managed hooks of Codex were never tried with an installed client.
            (TaintSinkAction::Deny, Some((HookVendor::Codex, _))) => {
                unkept("this is not supported for Codex, whose managed hooks were never tried")
            }
            (TaintSinkAction::Deny, Some((HookVendor::Claude, HookLaunch::PinnedVendor))) => {
                Ok(Self::Denied)
            }
            (TaintSinkAction::Deny, _) => unkept(
                "only verified hooks of a pinned Claude Code binary can enforce that \
                 (`--require-hooks`); shims and `--hook-arbitrary-command` do not, and \
                 `--non-interactive` does not change the policy",
            ),
        }
    }

    /// Refuse a hook configuration that leaves shell commands in skills to the hook alone, or that
    /// is for the other mode.
    pub(crate) fn check_configuration(self, guard: Option<&HookGuard>) -> Result<()> {
        let sandboxed = guard.is_some_and(|guard| guard.manifest().compose.is_some());
        match (self == Self::ComposeSandbox, sandboxed) {
            (true, false) => {
                return Err(compose::refuse(
                    "the hook configuration does not turn the vendor sandbox on; emit it with \
                     --compose-sandbox",
                ))
            }
            // That sandbox cannot start under Landlock, so the agent would have no shell at all.
            (false, true) => {
                return Err(compose::refuse(
                    "the hook configuration turns the vendor sandbox on, which only works with \
                     --sandbox-mode compose-bwrap",
                ))
            }
            _ => {}
        }
        if self == Self::Denied && !guard.is_some_and(|guard| guard.manifest().deny_shell) {
            return Err(TaintLockError::Hook(
                "the policy says `shell_network_write: deny`, but the hook configuration leaves \
                 shell commands in skills on; generate it with `hook-config emit --deny-shell`; \
                 the command was not started"
                    .to_string(),
            ));
        }
        Ok(())
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Denied => "shell_denied",
            Self::PathShimsPartial => "path_shims_partial",
            Self::ComposeSandbox => "compose_sandbox",
            Self::None => "none",
        }
    }

    /// What the operator is told before the command starts.
    pub(crate) fn notice(self, policy: TaintSinkAction) -> Option<&'static str> {
        match (self, policy) {
            (Self::Denied, _) => Some(
                "taintlock notice: `shell_network_write: deny` disables every shell call of the \
                 agent, from the first one on, harmless ones included; the default `prompt` does \
                 not",
            ),
            (Self::ComposeSandbox, TaintSinkAction::Prompt) => Some(compose::NOTICE),
            (Self::ComposeSandbox, TaintSinkAction::Deny) => Some(compose::DENY_NOTICE),
            (Self::PathShimsPartial | Self::None, _) => None,
        }
    }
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

    let shell_policy = cfg.taint.on_untrusted_read.shell_network_write;
    let hooks = options.hook_guard.as_ref();
    let hooks = hooks.map(|guard| (guard.vendor, guard.launch));
    let compose = match options.compose {
        None if cfg.sandbox.mode == SandboxMode::ComposeBwrap => Some(ComposeOptions::default()),
        chosen => chosen,
    };
    let shell_enforcement =
        ShellEnforcement::for_mode(compose.is_some(), shell_policy, hooks, options.enable_shims)?;

    if options.vault.is_none() && cfg.vault.as_ref().is_some_and(|vault| vault.enabled) {
        return Err(TaintLockError::CliUsage(
            "the policy turns vault mode on, but this session was started without it".to_string(),
        ));
    }

    let home_dir = match options.home_dir_override {
        Some(h) => h,
        None => env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| TaintLockError::Sandbox("HOME environment variable is unset".into()))?,
    };

    let workspace = checked_workspace(cfg, &options.config_dir, &home_dir)?;
    let mut hook_guard = options
        .hook_guard
        .map(|guard| HookGuard::preflight(guard, &options.command, &workspace, &home_dir))
        .transpose()?;
    shell_enforcement.check_configuration(hook_guard.as_ref())?;
    if let (Some(_), Some(guard)) = (&compose, &hook_guard) {
        guard.check_compose(cfg, &options.config_dir)?;
    }
    let command = match &hook_guard {
        Some(guard) => guard.bound_command(&options.command),
        None => options.command,
    };
    let vault_plan = match &options.vault {
        Some(launch) => {
            let config_dir = &options.config_dir;
            let plan = VaultPlan::resolve(
                cfg,
                &launch.options,
                launch.env.as_ref(),
                config_dir,
                &home_dir,
            )?;
            plan.check_keychain(compose.is_some())?;
            let expected = launch.expected_binding_sha256.as_ref();
            if expected.is_some_and(|sha256| plan.binding_sha256().ok().as_ref() != Some(sha256)) {
                return Err(TaintLockError::Vault(
                    "what the vault captures changed while the session was starting".to_string(),
                ));
            }
            Some(plan)
        }
        None => None,
    };
    let policy_sha256 = cfg.decision_policy_sha256()?;
    let audit_path = options.audit_path_override.unwrap_or_else(|| {
        let p = PathBuf::from(&cfg.audit.path);
        if p.is_absolute() {
            p
        } else {
            options.config_dir.join(p)
        }
    });
    // The configuration may name a relative path too. Both are seen from the launch directory.
    let given_audit_path = absolute(&audit_path)?;
    let audit_path = match &hook_guard {
        Some(_) => checked_audit_path(&given_audit_path, &[&workspace])?,
        None => given_audit_path.clone(),
    };

    let session_guard = SessionDirGuard::create_in(&env::temp_dir())?;
    // The box shows the session directory under its canonical name only.
    let session_root = match &compose {
        Some(_) => resolve_canonical_path(session_guard.path()),
        None => session_guard.path().to_path_buf(),
    };
    let session_root = session_root.as_path();
    let session_tmpdir = session_root.join("tmp");
    fs::create_dir_all(&session_tmpdir).map_err(|err| TaintLockError::io(&session_tmpdir, err))?;
    let tools = compose
        .as_ref()
        .map(|options| ComposeSession::check_host(options, &session_tmpdir))
        .transpose()?;

    let session_id = format!("sess_{}", mint_random_hex_token(8)?.as_str());

    let backend: Arc<dyn SecretBackend> = options
        .secret_backend
        .unwrap_or_else(|| Arc::new(HostSecretBackend::new(&options.config_dir)));
    let mut vault_session = match vault_plan {
        Some(plan) => Some(VaultSession::load(plan, backend.as_ref(), &command)?),
        None => None,
    };
    let vault = match &vault_session {
        Some(session) => Arc::clone(&session.vault),
        None => Arc::new(SecretVault::load_from_config(cfg, backend.as_ref())?),
    };
    let approval_gate = match &vault_session {
        Some(_) => Arc::new(ScrubbedGate::new(options.approval_gate, &vault)),
        None => options.approval_gate,
    };

    let ca = Arc::new(SessionCa::generate()?);
    let ca_pem_path = session_root.join("session-ca.pem");
    ca.write_ca_pem_file(&ca_pem_path)?;

    // A refusal here leaves nothing in the audit log, because no session began.
    let mut compose_env = Vec::new();
    let mut compose = match (tools, &hook_guard) {
        (Some(tools), Some(guard)) => {
            let proxy_url = format!("http://127.0.0.1:{}", compose::BOX_AGENT_PORT);
            compose_env = compose::kept_env(env::vars_os());
            if let Some(session) = &vault_session {
                compose_env.retain(|(name, _)| !session.withheld.contains(name));
            }
            compose_env.extend(command_env(
                &vault,
                &proxy_url,
                &ca_pem_path,
                &session_tmpdir,
                &resolve_canonical_path(&home_dir),
            ));
            let parts = SessionParts {
                cfg,
                base_dir: &options.config_dir,
                home: &home_dir,
                workspace: &workspace,
                session: session_root,
                ca_pem: &ca_pem_path,
                guard,
                tools,
            };
            Some(ComposeSession::prepare(parts, &mut compose_env).await?)
        }
        // The plan refuses this already.
        (Some(_), None) => return Err(compose::refuse("needs --require-hooks claude")),
        (None, _) => None,
    };

    if let Some(session) = &mut vault_session {
        let mut spec = SandboxSpec::from_config(
            cfg,
            &options.config_dir,
            &home_dir,
            &session_tmpdir,
            0,
            &session_ipc_socket_path(session_root),
            &ca_pem_path,
        )?;
        if let Some(guard) = &hook_guard {
            spec.extra_read_files = guard.readable_files();
        }
        spec.deny_read.extend(session.sources());
        let launcher = match &options.taintlock_bin_override {
            Some(path) => path.clone(),
            None => env::current_exe().map_err(TaintLockError::io_no_path)?,
        };
        let readable = match &compose {
            Some(compose) => Readable::Box(&compose.spec),
            None => Readable::platform(&spec, &launcher),
        };
        session.check_exposure(&readable, &workspace)?;
    }

    let mut log = AuditLogger::open(&audit_path)?;
    log.redact_with(AuditRedactor::new(cfg, &vault));
    let audit = Arc::new(Mutex::new(log));

    let taint = Arc::new(TaintEngine::new(cfg)?);
    if let Some(guard) = &hook_guard {
        taint.require_hooks(guard.vendor());
    }
    if compose.is_some() {
        taint.enable_compose_shell();
    }
    let ipc_sock_path = session_ipc_socket_path(session_root);
    let ipc = IpcServer::start_for_vault(
        &ipc_sock_path,
        Arc::clone(&taint),
        Arc::clone(&approval_gate),
        Some(Arc::clone(&audit)),
        Some(vault.scrub_rules()),
        Some(vault.token_rules()),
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
            approval_gate: Arc::clone(&approval_gate),
            tier0_credentials: vault_session
                .as_ref()
                .map(|session| session.record.tier0.clone())
                .unwrap_or_default(),
            binding_sha256: vault_session
                .as_ref()
                .map(|session| session.record.binding_sha256.clone())
                .unwrap_or_default(),
            ..ProxyOptions::default()
        },
    )
    .await?;

    let mut spec = SandboxSpec::from_config(
        cfg,
        &options.config_dir,
        &home_dir,
        &session_tmpdir,
        proxy.local_addr().port(),
        ipc.socket_path(),
        &ca_pem_path,
    )?;
    spec.strict = options.strict_sandbox || hook_guard.is_some();
    if let Some(session) = &vault_session {
        for path in session.sources() {
            if !spec.deny_read.contains(&path) {
                spec.deny_read.push(path);
            }
        }
    }
    if let Some(guard) = &hook_guard {
        spec.extra_read_files = guard.readable_files();
    }
    if let (Some(guard), None) = (&mut hook_guard, &compose) {
        let chosen = claude_config::is_chosen(env::var_os(CONFIG_DIR_ENV).as_deref());
        if guard.vendor() == HookVendor::Claude && !chosen {
            let dir = claude_config::create(session_root, &spec)?;
            guard.watch_config_dir(&dir);
            spec.claude_config_dir = Some(dir);
        }
    }

    let confinement = match &compose {
        Some(compose) => Confinement::ComposeBwrap(Box::new(compose.spec.clone())),
        None => Confinement::Platform,
    };
    let prepared = confinement.prepare(
        &spec,
        session_root,
        &command,
        options.taintlock_bin_override.as_deref(),
    )?;

    let mut env_remove: Vec<String> = cfg.secrets.iter().map(|s| s.name.clone()).collect();
    env_remove.push("TAINTLOCK_ADMIN_NONCE".to_string());
    if hook_guard.is_some() {
        env_remove.extend(REMOVED_ENV.map(str::to_string));
    }

    let env_clear = confinement.clears_env() || vault_session.is_some();
    let mut env_set = match &compose {
        Some(_) => compose_env,
        None => command_env(
            &vault,
            &proxy.proxy_url(),
            &ca_pem_path,
            &spec.tmpdir,
            &spec.home_dir,
        ),
    };
    if let (Some(session), None) = (&vault_session, &compose) {
        env_remove.extend(session.withheld.iter().cloned());
        let mut inherited = inherited_env(env::vars_os(), &env_remove);
        inherited.append(&mut env_set);
        env_set = inherited;
    }
    if let Some(dir) = &spec.claude_config_dir {
        let dir = dir.to_string_lossy().into_owned();
        env_set.push((CONFIG_DIR_ENV.to_string(), dir));
    }
    // Child-scoped IPC UDS env vars (admin_nonce is never exposed).
    for (k, v) in ipc.child_env_vars() {
        env_set.push((k.to_string(), v));
    }
    env_set.push((SESSION_ID_ENV.to_string(), session_id.clone()));

    if options.enable_shims {
        let shim_dir = spec.tmpdir.join("shims");
        let self_bin = match &options.taintlock_bin_override {
            Some(p) => p.clone(),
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

    if let Some(session) = &mut compose {
        let port = proxy.local_addr().port();
        let gate = &approval_gate;
        if let Err(err) = session.open_doors(&taint, gate, &audit, &session_id, port) {
            stop_listeners(proxy, &mut compose, ipc).await;
            return Err(err);
        }
    }

    if let Some(guard) = &hook_guard {
        let session_only = [IPC_SOCK_ENV, IPC_TOKEN_ENV, SESSION_ID_ENV];
        let tested = SelfTest {
            cfg,
            guard,
            spec: &spec,
            session_root,
            launcher: options.taintlock_bin_override.as_deref(),
            confinement: &confinement,
            env_set: env_set
                .iter()
                .filter(|(name, _)| !session_only.contains(&name.as_str()))
                .cloned()
                .collect(),
            env_remove: env_remove.clone(),
            env_clear,
        }
        .run()
        .await;
        if let Err(err) = tested {
            stop_listeners(proxy, &mut compose, ipc).await;
            return Err(err);
        }
    }

    if let Some(session) = &mut compose {
        if let Err(err) = session.claim_placeholders() {
            stop_listeners(proxy, &mut compose, ipc).await;
            return Err(err);
        }
    }

    let mut start_details = json!({
        "workspace": spec.workspace.to_string_lossy(),
        "proxy_port": spec.proxy_port,
        "secret_count": vault.secret_count(),
        "policy_sha256": policy_sha256,
        "evaluator_version": EVALUATOR_VERSION,
        "shell_network_write": shell_policy,
        "launch": hooks.map_or("no_hooks", |(_, launch)| launch.as_str()),
        "shell_enforcement": shell_enforcement.as_str(),
    });
    if let Some(session) = &compose {
        start_details["enforcement_mode"] = json!(COMPOSE_ENFORCEMENT);
        start_details["compose"] = session.start_details();
    }
    if let Some(session) = &vault_session {
        start_details["vault"] = session.record.details();
    }
    if let Err(err) = crate::audit::append_shared(
        &audit,
        AuditEvent {
            session_id: session_id.clone(),
            surface: AuditSurface::Sandbox,
            event_type: "session_start".to_string(),
            owasp_tag: OwaspTag::None,
            decision: AuditDecision::Info,
            details: start_details,
            timestamp: None,
        },
    ) {
        stop_listeners(proxy, &mut compose, ipc).await;
        return Err(err);
    }

    // The last look before the command starts: the path still resolves to the opened log, outside
    // what the command can write, and the log gained no other name since it was checked.
    let still_bound = match &hook_guard {
        Some(_) => recheck_audit(&audit, &given_audit_path, &[&spec.workspace, &spec.tmpdir]),
        None => Ok(()),
    };
    if let Err(err) = still_bound {
        stop_listeners(proxy, &mut compose, ipc).await;
        return Err(err);
    }

    if let Some(notice) = shell_enforcement.notice(shell_policy) {
        eprintln!("{notice}");
    }

    let (chunk_tx, mut chunk_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let killer_slot: SharedChildKiller = Arc::new(Mutex::new(None));
    let killer_for_thread = Arc::clone(&killer_slot);

    let program = prepared.program;
    let args = prepared.args;
    let cwd = spec.workspace.clone();
    let scrub_rules = vault.scrub_rules();
    let timeout = options.timeout;

    if let Some(guard) = &hook_guard {
        taint.set_hook_start_deadline(Instant::now() + guard.start_timeout());
    }
    let mut monitor = hook_guard
        .as_ref()
        .map(|guard| GuardMonitor::start(guard.clone(), Arc::clone(&taint), &killer_slot))
        .transpose()?;
    let mut pty_task = tokio::task::spawn_blocking(move || {
        run_in_pty_internal(
            &program,
            &args,
            &env_set,
            &env_remove,
            env_clear,
            &cwd,
            scrub_rules,
            |chunk| {
                let _ = chunk_tx.send(chunk.to_vec());
                Ok(())
            },
            timeout,
            Some(killer_for_thread),
        )
    });

    let mut interrupt_audit = Ok(());
    let mut interrupted_code: Option<u32> = None;
    let mut output_failed = false;
    let mut warning_checked = false;
    let sig_fut = wait_for_termination_signal();
    tokio::pin!(sig_fut);
    let mut stopped_by_guard = false;

    loop {
        tokio::select! {
            maybe_chunk = chunk_rx.recv() => {
                match maybe_chunk {
                    Some(bytes) => {
                        // The launcher writes any warning before the child can produce output.
                        if !warning_checked {
                            warning_checked = true;
                            report_launcher_warning(session_root);
                        }
                        if output_sink
                            .write_all(&bytes)
                            .and_then(|()| output_sink.flush())
                            .is_err()
                        {
                            output_failed = true;
                            stop_owned_child(&killer_slot);
                            break;
                        }
                    }
                    None => break,
                }
            }
            () = GuardMonitor::fired(&mut monitor) => {
                stopped_by_guard = true;
                stop_owned_process_group(&killer_slot);
                break;
            }
            sig_code = &mut sig_fut, if interrupted_code.is_none() => {
                interrupted_code = Some(sig_code);
                stop_owned_child(&killer_slot);
                interrupt_audit = crate::audit::append_shared(&audit, AuditEvent {
                        session_id: session_id.clone(),
                        surface: AuditSurface::Supervisor,
                        event_type: "session_interrupted".to_string(),
                        owasp_tag: OwaspTag::None,
                        decision: AuditDecision::Info,
                        details: json!({"exit_code": sig_code}),
                        timestamp: None,
                    });
                break;
            }
        }
    }

    let pty_res = if output_failed {
        let _ = tokio::time::timeout(Duration::from_secs(1), &mut pty_task).await;
        Err(TaintLockError::OutputSinkFailure)
    } else if stopped_by_guard {
        // The gate can close before the command has been spawned, so stop it until it is gone.
        for _ in 0..10 {
            if tokio::time::timeout(GUARD_INTERVAL, &mut pty_task)
                .await
                .is_ok()
            {
                break;
            }
            stop_owned_process_group(&killer_slot);
        }
        Err(hook_failure(&taint))
    } else if let Some(code) = interrupted_code {
        let _ = tokio::time::timeout(Duration::from_secs(1), &mut pty_task).await;
        Ok(PtyRunResult {
            exit_code: code,
            redacted_secrets: Vec::new(),
        })
    } else {
        match pty_task.await {
            Ok(res) => res,
            Err(err) => Err(TaintLockError::Sandbox(format!(
                "PTY worker task failed: {}",
                err
            ))),
        }
    };

    if !warning_checked {
        report_launcher_warning(session_root);
    }
    drop(monitor);
    let unfinished = stop_listeners(proxy, &mut compose, ipc).await;
    interrupt_audit?;
    let pty_res = match &hook_guard {
        Some(guard) => {
            let mode = compose.as_ref().map(|_| COMPOSE_ENFORCEMENT);
            conclude_guarded_session(
                guard,
                &taint,
                &audit,
                &session_id,
                unfinished,
                mode,
                pty_res,
            )?
        }
        None => pty_res,
    };
    // How the box was used, for the record of the end, whatever that is.
    let mut end_details = json!({});
    if let Some(session) = &mut compose {
        end_details["enforcement_mode"] = json!(COMPOSE_ENFORCEMENT);
        end_details["compose"] = session.finish();
    }
    if let Ok(ref res) = pty_res {
        if !res.redacted_secrets.is_empty() {
            crate::audit::append_shared(
                &audit,
                AuditEvent {
                    session_id: session_id.clone(),
                    surface: AuditSurface::Shell,
                    event_type: "pty_secret_scrubbed".to_string(),
                    owasp_tag: OwaspTag::Asi02,
                    decision: AuditDecision::Allow,
                    details: json!({"redacted_secrets": res.redacted_secrets}),
                    timestamp: None,
                },
            )?;
        }
        end_details["exit_code"] = json!(res.exit_code);
        crate::audit::append_shared(
            &audit,
            AuditEvent {
                session_id: session_id.clone(),
                surface: AuditSurface::Sandbox,
                event_type: "session_end".to_string(),
                owasp_tag: OwaspTag::None,
                decision: AuditDecision::Info,
                details: end_details.clone(),
                timestamp: None,
            },
        )?;
    }

    if let Err(err) = &pty_res {
        record_failed_session_end(&audit, &session_id, err, end_details)?;
    }
    drop(compose);
    drop(session_guard);
    pty_res
}

/// How `session_start` and `session_end` name compose mode. Without it they name no mode.
const COMPOSE_ENFORCEMENT: &str = "compose_bwrap";

/// What a vault session passes on of the supervisor's own environment: each variable by name, and
/// none of `removed`. One that is not valid UTF-8 cannot be checked and is left out.
fn inherited_env(
    parent: impl IntoIterator<Item = (OsString, OsString)>,
    removed: &[String],
) -> Vec<(String, String)> {
    let mut kept = Vec::new();
    for (name, value) in parent {
        match (name.into_string(), value.into_string()) {
            (Ok(name), Ok(value)) if !removed.contains(&name) => kept.push((name, value)),
            (Ok(_), Ok(_)) => {}
            (name, _) => {
                let name = name.unwrap_or_else(|name| name.to_string_lossy().into_owned());
                eprintln!("taintlock warning: {name} is not valid UTF-8 and is not passed on");
            }
        }
    }
    kept
}

/// What the command's environment holds in every mode, except for what belongs to the supervisor's
/// socket.
fn command_env(
    vault: &SecretVault,
    proxy_url: &str,
    ca_pem_path: &Path,
    tmpdir: &Path,
    home: &Path,
) -> Vec<(String, String)> {
    // 1. Opaque secret handles only (zero real secret bytes).
    let mut env_set: Vec<(String, String)> = vault.child_env_handles().into_iter().collect();
    // 2. Proxy routing variables.
    for var in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
    ] {
        env_set.push((var.to_string(), proxy_url.to_string()));
    }
    env_set.push(("NO_PROXY".to_string(), String::new()));
    env_set.push(("no_proxy".to_string(), String::new()));
    // 3. Ephemeral CA trust env vars (host trust store untouched).
    for (k, v) in SessionCa::child_env_vars(ca_pem_path) {
        env_set.push((k.to_string(), v));
    }
    // 4. Session paths and HOME.
    env_set.push(("TMPDIR".to_string(), tmpdir.to_string_lossy().into_owned()));
    env_set.push(("HOME".to_string(), home.to_string_lossy().into_owned()));
    env_set
}

/// Close everything the command can talk to. Returns the number of supervisor connections that were
/// cut off.
async fn stop_listeners(
    proxy: ProxyHandle,
    compose: &mut Option<ComposeSession>,
    ipc: IpcHandle,
) -> usize {
    proxy.shutdown().await;
    if let Some(session) = compose {
        session.close_doors().await;
    }
    ipc.shutdown().await
}

/// Whether `given` still leads to the audit log that is open, and nothing `writable` does.
fn recheck_audit(audit: &Mutex<AuditLogger>, given: &Path, writable: &[&Path]) -> Result<()> {
    let resolved = checked_audit_path(given, writable)?;
    let log = audit
        .lock()
        .map_err(|_| TaintLockError::Hook("audit lock poisoned".to_string()))?;
    if resolved != log.path() {
        return Err(TaintLockError::Hook(
            "the audit log path changed while the session was prepared".to_string(),
        ));
    }
    log.check_identity()
}

/// Print the launcher's warning on the supervisor's own stderr, apart from the child's output.
fn report_launcher_warning(session_root: &Path) {
    if let Some(warning) = take_launcher_warning(session_root) {
        eprintln!("{warning}");
    }
}

fn stop_owned_child(killer_slot: &SharedChildKiller) {
    if let Ok(mut guard) = killer_slot.lock() {
        if let Some(mut child) = guard.take() {
            let _ = child.killer.kill();
        }
    }
}

/// Kill the command and everything still in its process group. A descendant that moved to a
/// session of its own survives, with every gate and the proxy closed to it. In compose mode the
/// command is the outer bubblewrap, and then nothing survives: the kernel ends the whole box.
fn stop_owned_process_group(killer_slot: &SharedChildKiller) {
    use nix::sys::signal::{killpg, Signal};
    use nix::unistd::Pid;

    let Some(mut child) = killer_slot.lock().ok().and_then(|mut slot| slot.take()) else {
        return;
    };
    // The PTY child leads its own session, so its pid names its process group.
    let group = child.pid.and_then(|pid| i32::try_from(pid).ok());
    if group.is_none_or(|pid| killpg(Pid::from_raw(pid), Signal::SIGKILL).is_err()) {
        let _ = child.killer.kill();
    }
}

/// Checks a guarded session on a thread of its own, so that neither a blocked terminal nor a slow
/// command delays a check. When the session is invalidated it stops the command itself.
struct GuardMonitor {
    done: Arc<AtomicBool>,
    fired: tokio::sync::oneshot::Receiver<()>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl GuardMonitor {
    fn start(
        guard: HookGuard,
        taint: Arc<TaintEngine>,
        killer_slot: &SharedChildKiller,
    ) -> Result<Self> {
        let done = Arc::new(AtomicBool::new(false));
        let (tx, fired) = tokio::sync::oneshot::channel();
        let (stop, killer_slot) = (Arc::clone(&done), Arc::clone(killer_slot));
        let thread = std::thread::Builder::new()
            .spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    if guard.check_configuration().is_err() {
                        taint.close_gates(GateClosure::HookConfigChanged);
                    }
                    if taint.gate_closure().is_some_and(GateClosure::is_final) {
                        let _ = tx.send(());
                        // The gates can close before the command has been spawned.
                        while !stop.load(Ordering::SeqCst) {
                            stop_owned_process_group(&killer_slot);
                            std::thread::park_timeout(GUARD_INTERVAL);
                        }
                        return;
                    }
                    std::thread::park_timeout(GUARD_INTERVAL);
                }
            })
            .map_err(TaintLockError::io_no_path)?;
        Ok(Self {
            done,
            fired,
            thread: Some(thread),
        })
    }

    /// Resolves once the session is invalidated, or if the monitor is gone. Without one, never.
    async fn fired(monitor: &mut Option<Self>) {
        match monitor {
            Some(monitor) => {
                let _ = (&mut monitor.fired).await;
            }
            None => std::future::pending().await,
        }
    }
}

impl Drop for GuardMonitor {
    fn drop(&mut self) {
        self.done.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            let _ = thread.join();
        }
    }
}

fn hook_failure(taint: &TaintEngine) -> TaintLockError {
    let why = taint
        .gate_closure()
        .map_or("the hook checks stopped", GateClosure::as_str);
    TaintLockError::Hook(format!("session invalidated: {why}"))
}

/// Verify the hook files once more and record whether the session's hook evidence holds. A
/// session without it fails, whatever its command returned. `unfinished` counts connections that
/// were cut off, which may have carried a report.
fn conclude_guarded_session(
    guard: &HookGuard,
    taint: &TaintEngine,
    audit: &Mutex<AuditLogger>,
    session_id: &str,
    unfinished: usize,
    enforcement_mode: Option<&str>,
    result: Result<PtyRunResult>,
) -> Result<Result<PtyRunResult>> {
    // From here on no event can change what is about to be recorded.
    let status = taint.seal_hooks();
    if guard.check_everything().is_err() {
        taint.close_gates(GateClosure::HookConfigChanged);
    } else if taint.gate_closure() == Some(GateClosure::AwaitingSessionStart) {
        taint.close_gates(GateClosure::SessionStartMissing);
    }
    let closure = taint.gate_closure();
    let complete = status.outstanding == 0 && unfinished == 0;
    let (event_type, decision) = match (closure, complete) {
        (Some(_), _) => (INVALIDATED_EVENT, AuditDecision::Deny),
        (None, false) => (INCOMPLETE_EVENT, AuditDecision::Deny),
        (None, true) => (VERIFIED_EVENT, AuditDecision::Info),
    };
    let reason = match (closure, complete) {
        (Some(closure), _) => Some(closure.as_str()),
        (None, false) => Some("a tool call or a supervisor connection has no recorded end"),
        (None, true) => None,
    };
    let mut details = json!({
        "target": guard.vendor(),
        "launch": guard.launch().as_str(),
        // Complete evidence about an unidentified program shows nothing about a vendor.
        "qualification_eligible": closure.is_none()
            && complete
            && status.skill_commands == 0
            && guard.launch() == HookLaunch::PinnedVendor,
        "session_started": status.session_started,
        "calls_completed": status.completed,
        "calls_failed": status.failed,
        "calls_interrupted": status.interrupted,
        // Calls the vendor never reported as finished. Their taint stands.
        "calls_without_completion": status.outstanding,
        // Shell commands in the text of skills that ran. No vendor reports their end.
        "skill_commands_admitted": status.skill_commands,
        "connections_cut_off": unfinished,
        "config_sha256": guard.manifest().config_sha256,
        "taintlock_bin_sha256": guard.manifest().taintlock_bin_sha256,
        "vendor_bin_sha256": guard.manifest().vendor_bin.as_ref().map(|bin| &bin.sha256),
        "reason": reason,
    });
    if let Some(mode) = enforcement_mode {
        details["enforcement_mode"] = json!(mode);
    }
    let recorded = crate::audit::append_shared(
        audit,
        AuditEvent {
            session_id: session_id.to_string(),
            surface: AuditSurface::Supervisor,
            event_type: event_type.to_string(),
            owasp_tag: OwaspTag::None,
            decision,
            details,
            timestamp: None,
        },
    );
    if recorded.is_err() {
        // Without its verdict in the log the session has none, so nothing more is recorded.
        taint.close_gates(GateClosure::AuditFailed);
        return Err(hook_failure(taint));
    }
    Ok(match closure {
        Some(_) => Err(hook_failure(taint)),
        None if !complete && result.is_ok() => Err(TaintLockError::HookIncomplete {
            calls: status.outstanding,
            connections: unfinished,
        }),
        None => result,
    })
}

fn terminal_audit_error() -> TaintLockError {
    TaintLockError::Sandbox(
        "the child did not complete and the terminal audit record could not be written".to_string(),
    )
}

fn record_failed_session_end(
    audit: &Mutex<AuditLogger>,
    session_id: &str,
    err: &TaintLockError,
    mut details: Value,
) -> Result<()> {
    let outcome = match err {
        TaintLockError::ChildTimeout => "timed_out",
        TaintLockError::OutputSinkFailure => "output_unavailable",
        TaintLockError::Hook(_) => "hooks_invalidated",
        TaintLockError::HookIncomplete { .. } => "hooks_incomplete",
        _ => "worker_error",
    };
    details["outcome"] = json!(outcome);
    let mut guard = audit.lock().map_err(|_| terminal_audit_error())?;
    guard
        .append(AuditEvent {
            session_id: session_id.to_string(),
            surface: AuditSurface::Supervisor,
            event_type: "session_end".to_string(),
            owasp_tag: OwaspTag::None,
            decision: AuditDecision::Info,
            details,
            timestamp: None,
        })
        .map_err(|_| terminal_audit_error())?;
    Ok(())
}

async fn wait_for_termination_signal() -> u32 {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => 130,
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => 143,
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        130
    }
}

fn merge_unique(target: &mut Vec<String>, additions: Vec<String>) {
    for item in additions {
        if !target.contains(&item) {
            target.push(item);
        }
    }
}

#[cfg(all(unix, test))]
mod session_preflight_tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn closed_output_ends_the_local_session_and_records_the_reason() {
        use crate::audit::verify_audit_log;
        use crate::config::AuthMode;
        use crate::taint::NonInteractiveDenyGate;
        use std::io;
        struct Closed;
        impl Write for Closed {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "fictional output unavailable",
                ))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home");
        let work = root.path().join("workspace");
        fs::create_dir(&home).unwrap();
        fs::create_dir(&work).unwrap();
        let audit_path = root.path().join("audit.jsonl");
        let mut cfg = Config::from_yaml_str(&Config::starter_yaml(AuthMode::ApiKey)).unwrap();
        cfg.secrets.clear();
        cfg.egress.intercept_hosts = vec!["fixture.invalid".to_string()];
        cfg.egress.llm_hosts.clear();
        cfg.egress.tunnel_hosts.clear();
        cfg.taint.trusted_read_hosts.clear();
        cfg.sandbox.workspace = "workspace".into();
        cfg.validate().unwrap();
        let opts = SupervisorRunOptions {
            config_dir: root.path().to_path_buf(),
            command: vec![
                "/bin/sh".into(),
                "-c".into(),
                "i=0; while [ $i -lt 180 ]; do printf 'fixture output\\n'; i=$((i+1)); done; /bin/sleep 2; printf finished > child-finished".into(),
            ],
            approval_gate: Arc::new(NonInteractiveDenyGate),
            audit_path_override: Some(audit_path.clone()),
            home_dir_override: Some(home),
            secret_backend: None,
            timeout: Some(Duration::from_secs(5)),
            enable_shims: false,
            taintlock_bin_override: None,
            upstream_extra_roots: Vec::new(),
            strict_sandbox: false,
            hook_guard: None,
            compose: None,
            vault: None,
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let err = rt
            .block_on(run_supervised(&cfg, opts, &mut Closed))
            .unwrap_err();
        assert!(matches!(err, TaintLockError::OutputSinkFailure));
        assert!(!work.join("child-finished").exists());
        assert_eq!(verify_audit_log(&audit_path).unwrap().record_count, 2);
        let log = fs::read_to_string(audit_path).unwrap();
        assert!(log.contains("output_unavailable"));
        assert!(!log.contains("fictional output unavailable"));
    }

    #[test]
    fn missing_log_fails_terminal_audit() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("audit");
        let audit = Mutex::new(AuditLogger::open(&path).unwrap());
        fs::remove_file(path).unwrap();
        assert!(record_failed_session_end(
            &audit,
            "fixture",
            &TaintLockError::ChildTimeout,
            json!({})
        )
        .is_err());
    }

    #[test]
    fn a_log_that_moved_or_gained_a_name_is_found_before_the_command_starts() {
        type Change = fn(&Path);
        let changes: [Change; 4] = [
            |root| fs::hard_link(root.join("logs/audit"), root.join("ws/alias")).unwrap(),
            |root| {
                fs::rename(root.join("logs/audit"), root.join("logs/old")).unwrap();
                fs::write(root.join("logs/audit"), "").unwrap();
            },
            // The same file under the same name, in another directory.
            |root| {
                fs::rename(root.join("logs"), root.join("before")).unwrap();
                fs::create_dir(root.join("logs")).unwrap();
                fs::rename(root.join("before/audit"), root.join("logs/audit")).unwrap();
            },
            |root| {
                fs::rename(root.join("logs"), root.join("ws/logs")).unwrap();
                std::os::unix::fs::symlink(root.join("ws/logs"), root.join("logs")).unwrap();
            },
        ];
        for (index, change) in changes.iter().enumerate() {
            let folder = tempfile::tempdir().unwrap();
            let root = fs::canonicalize(folder.path()).unwrap();
            let ws = root.join("ws");
            fs::create_dir(&ws).unwrap();
            let given = root.join("logs/audit");
            let checked = checked_audit_path(&given, &[&ws]).unwrap();
            assert!(!root.join("logs").exists(), "the check creates nothing");
            let audit = Mutex::new(AuditLogger::open(checked).unwrap());
            recheck_audit(&audit, &given, &[&ws]).unwrap();
            change(&root);
            assert!(recheck_audit(&audit, &given, &[&ws]).is_err(), "{index}");
            // What changes later than this check is found by the next record.
            let end = record_failed_session_end(
                &audit,
                "fixture",
                &TaintLockError::ChildTimeout,
                json!({}),
            );
            assert!(end.is_err(), "{index}");
        }
    }

    #[test]
    fn terminal_audit_failure_is_not_silent() {
        let folder = tempfile::tempdir().unwrap();
        let logger =
            Mutex::new(AuditLogger::open(folder.path().join("private-fictional.log")).unwrap());
        let _ = std::panic::catch_unwind(|| {
            let _held = logger.lock().unwrap();
            panic!("fictional lock failure");
        });
        let err = record_failed_session_end(
            &logger,
            "private-fictional-name",
            &TaintLockError::ChildTimeout,
            json!({}),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("terminal audit record could not be written"));
        assert!(!err.contains("private-fictional"));
    }

    /// Measured on names alone, so that Linux finds what only macOS would refuse to bind.
    #[test]
    fn every_socket_of_a_session_fits_below_the_temporary_directory_of_macos() {
        use std::os::unix::fs::PermissionsExt;
        // The form of the default, with its links resolved, and a longer one of a nested directory.
        let default = format!("/private/var/folders/zz/{}/T", "0".repeat(30));
        assert_eq!(default.len(), 56);
        let nested = format!("{default}/{}", "n".repeat(13));
        assert_eq!(nested.len(), 70);

        let folder = tempfile::tempdir().unwrap();
        let session = SessionDirGuard::create_in(folder.path()).unwrap();
        let mode = fs::metadata(session.path()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        let name = session.path().file_name().unwrap();
        for base in [&default, &nested] {
            let root = Path::new(base).join(name);
            check_session_ipc_path(&root).unwrap();
            let own = session_ipc_socket_path(&root);
            assert_eq!(own.as_os_str().len(), base.len() + SOCKET_SUFFIX_LEN);
            let doors = [
                compose::AGENT_SOCKET,
                compose::SHELL_SOCKET,
                compose::SOCKS_SOCKET,
            ];
            let doors = doors.map(|door| root.join("box").join(door));
            for socket in [own, self_test_socket_path(&root)].iter().chain(&doors) {
                let length = socket.as_os_str().len();
                assert!(length <= MAX_SOCKET_PATH, "{length}: {}", socket.display());
            }
        }
    }

    #[test]
    fn checks_socket_address_without_touching_the_filesystem() {
        assert!(check_session_ipc_path(Path::new("/tmp/taintlock-fictional")).is_ok());
        let long = Path::new("/tmp").join("private-fictional-name-".repeat(12));
        let err = check_session_ipc_path(&long).unwrap_err().to_string();
        assert!(err.contains("set TMPDIR to a shorter private directory"));
        assert!(!err.contains("private-fictional-name"));
    }
}
