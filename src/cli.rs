use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::audit::{verify_audit_log, AuditLogger};
use crate::config::{AuthMode, Config};
use crate::error::{Result, TaintLockError};
use crate::ipc::{IpcClient, IPC_SOCK_ENV, IPC_TOKEN_ENV};
use crate::lockfile::Lockfile;
use crate::mcp::{
    AutoPinFirstRunGate, DenyUnpinnedGate, McpProxy, McpProxyOptions, PinApprovalGate, TtyPinGate,
};
use crate::ptywrap::{run_supervised, SupervisorRunOptions};
use crate::reposcan::scan_repository;
use crate::sandbox::apply_landlock_and_exec;
use crate::shims::execute_shim;
use crate::taint::{ApprovalGate, NonInteractiveDenyGate, TtyApprovalGate};
use crate::wrap::{
    build_agent_command, rollback_mcp_config_file, wrap_mcp_config_file, AgentTarget,
};

pub const DEFAULT_CONFIG_PATH: &str = "taintlock.yaml";
pub const DEFAULT_LOCK_PATH: &str = "taintlock.lock";

#[derive(Debug, Parser)]
#[command(
    name = "taintlock",
    version,
    about = "Local runtime supervisor for coding agents with secret-handle vaulting, cross-surface session taint tracking, and OS kernel confinement."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run a coding agent or command inside the TaintLock supervisor.
    Run(RunArgs),
    /// Ergonomic wrapper launching Claude Code or Codex CLI under TaintLock supervision.
    Wrap(WrapArgs),
    /// Wrap or roll back an MCP config JSON file so servers run through taintlock mcp-proxy.
    McpWrap(McpWrapArgs),
    /// Wrap an MCP stdio server with SHA-256 tools/list pinning and shared taint tracking.
    McpProxy(McpProxyArgs),
    /// Generate a strict starter taintlock.yaml policy file.
    Init(InitArgs),
    /// Scan a repository for risky MCP, editor task, or git hook configurations.
    CheckRepo(CheckRepoArgs),
    /// Inspect and verify hash-chained JSONL audit logs.
    Audit(AuditArgs),
    /// Strictly validate taintlock.yaml (and optionally taintlock.lock) and exit non-zero on error.
    Validate(ValidateArgs),
    /// Internal Linux Landlock self-confinement helper invoked by `taintlock run`.
    #[command(name = "__landlock-exec", hide = true)]
    LandlockExec(LandlockExecArgs),
    /// Internal session-only PATH shim helper for git/gh/ssh taint gating.
    #[command(name = "__shim", hide = true)]
    Shim(ShimArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum NonInteractiveMode {
    Deny,
    Prompt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum WrapAgentArg {
    Claude,
    Codex,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Path to the strict taintlock.yaml policy manifest.
    #[arg(short, long, default_value = DEFAULT_CONFIG_PATH)]
    pub config: PathBuf,

    /// Behavior when a tainted Tier 1 sink requires approval without an interactive TTY.
    #[arg(long, value_enum, default_value_t = NonInteractiveMode::Prompt)]
    pub non_interactive: NonInteractiveMode,

    /// Optional override path for the hash-chained JSONL audit log.
    #[arg(long)]
    pub audit: Option<PathBuf>,

    /// Optional hard execution timeout in seconds for the confined command.
    #[arg(long)]
    pub timeout_secs: Option<u64>,

    /// Enable temporary session-scoped PATH shims for git, gh, and ssh taint checks.
    #[arg(long, default_value_t = false)]
    pub enable_shims: bool,

    /// Command and arguments to execute under supervision.
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
pub struct WrapArgs {
    /// Coding agent to supervise (`claude` or `codex`).
    #[arg(value_enum)]
    pub agent: WrapAgentArg,

    /// Path to the strict taintlock.yaml policy manifest.
    #[arg(short, long, default_value = DEFAULT_CONFIG_PATH)]
    pub config: PathBuf,

    /// Behavior when a tainted Tier 1 sink requires approval without an interactive TTY.
    #[arg(long, value_enum, default_value_t = NonInteractiveMode::Prompt)]
    pub non_interactive: NonInteractiveMode,

    /// Optional override path for the hash-chained JSONL audit log.
    #[arg(long)]
    pub audit: Option<PathBuf>,

    /// Enable temporary session-scoped PATH shims for git, gh, and ssh taint checks.
    #[arg(long, default_value_t = false)]
    pub enable_shims: bool,

    /// Validate policy and print the supervised launch plan without executing the agent binary.
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,

    /// Extra arguments forwarded to the coding agent.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub extra_args: Vec<String>,
}

#[derive(Debug, Args)]
pub struct McpWrapArgs {
    /// Path to `.mcp.json` or `.cursor/mcp.json` to wrap or roll back.
    #[arg(short, long)]
    pub file: PathBuf,

    /// Path to `taintlock.yaml` passed to wrapped `taintlock mcp-proxy` entries.
    #[arg(short, long, default_value = DEFAULT_CONFIG_PATH)]
    pub config: PathBuf,

    /// Path to `taintlock.lock` passed to wrapped `taintlock mcp-proxy` entries.
    #[arg(long, default_value = DEFAULT_LOCK_PATH)]
    pub lock: PathBuf,

    /// Optional path to the `taintlock` binary written into wrapped entries (defaults to current executable).
    #[arg(long)]
    pub taintlock_bin: Option<PathBuf>,

    /// Restore the original MCP config file from `<file>.taintlock.bak`.
    #[arg(long, default_value_t = false)]
    pub rollback: bool,
}

#[derive(Debug, Args)]
pub struct LandlockExecArgs {
    /// Path to the JSON-encoded SandboxSpec written by the supervisor.
    #[arg(long)]
    pub spec: PathBuf,

    /// Target command and arguments to exec after applying Landlock rules.
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
pub struct ShimArgs {
    /// Tool name (`git`, `gh`, or `ssh`).
    pub tool: String,

    /// Original command arguments passed to the shimmed tool.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub args: Vec<String>,
}

#[derive(Debug, Args)]
pub struct McpProxyArgs {
    /// Logical MCP server identifier matching taintlock.yaml and taintlock.lock.
    #[arg(long)]
    pub name: String,

    /// Path to the strict taintlock.yaml policy manifest.
    #[arg(short, long, default_value = DEFAULT_CONFIG_PATH)]
    pub config: PathBuf,

    /// Path to the canonical SHA-256 taintlock.lock file.
    #[arg(long, default_value = DEFAULT_LOCK_PATH)]
    pub lock: PathBuf,

    /// Explicitly authorize pinning an unpinned MCP server on first run without TTY prompt.
    #[arg(long, default_value_t = false)]
    pub pin_first_run: bool,

    /// Behavior when an unpinned MCP server requires first-run pin confirmation without a TTY.
    #[arg(long, value_enum, default_value_t = NonInteractiveMode::Prompt)]
    pub non_interactive: NonInteractiveMode,

    /// Optional override path for the hash-chained JSONL audit log.
    #[arg(long)]
    pub audit: Option<PathBuf>,

    /// Child MCP server command and arguments.
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum InitProfile {
    ApiKey,
    OauthCompat,
    CodexCli,
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Starter profile mode.
    #[arg(long, value_enum, default_value_t = InitProfile::ApiKey)]
    pub profile: InitProfile,

    /// Destination path for generated policy file.
    #[arg(short, long, default_value = DEFAULT_CONFIG_PATH)]
    pub output: PathBuf,

    /// Overwrite an existing policy file.
    #[arg(long, default_value_t = false)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct CheckRepoArgs {
    /// Target repository directory to inspect.
    #[arg(short, long, default_value = ".")]
    pub path: PathBuf,

    /// Optional policy manifest to validate alongside repository inspection.
    #[arg(short, long)]
    pub config: Option<PathBuf>,

    /// Optional path to taintlock.lock to verify whether repository MCP servers are pinned.
    #[arg(long)]
    pub lock: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct AuditArgs {
    #[command(subcommand)]
    pub action: AuditSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum AuditSubcommand {
    /// Verify the SHA-256 hash chain of a JSONL audit log file.
    Verify {
        /// Path to the JSONL audit log file.
        path: PathBuf,
    },
}

#[derive(Debug, Args)]
pub struct ValidateArgs {
    /// Path to the strict taintlock.yaml policy manifest.
    #[arg(short, long, default_value = DEFAULT_CONFIG_PATH)]
    pub config: PathBuf,

    /// Optional path to a taintlock.lock file to validate.
    #[arg(long)]
    pub lock: Option<PathBuf>,
}

pub fn run_from_env() -> Result<u8> {
    let cli = Cli::parse();
    dispatch(cli)
}

pub fn dispatch(cli: Cli) -> Result<u8> {
    match cli.command {
        Commands::Run(args) => handle_run(args),
        Commands::Wrap(args) => handle_wrap(args),
        Commands::McpWrap(args) => handle_mcp_wrap(args).map(|()| 0),
        Commands::McpProxy(args) => handle_mcp_proxy(args).map(|()| 0),
        Commands::Init(args) => handle_init(args).map(|()| 0),
        Commands::CheckRepo(args) => handle_check_repo(args).map(|()| 0),
        Commands::Audit(args) => handle_audit(args).map(|()| 0),
        Commands::Validate(args) => handle_validate(args).map(|()| 0),
        Commands::LandlockExec(args) => {
            apply_landlock_and_exec(&args.spec, &args.command).map(|()| 0)
        }
        Commands::Shim(args) => execute_shim(&args.tool, &args.args),
    }
}

fn handle_run(args: RunArgs) -> Result<u8> {
    let cfg = Config::from_file(&args.config)?;
    let config_dir = args
        .config
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();

    let approval_gate: Arc<dyn ApprovalGate> = match args.non_interactive {
        NonInteractiveMode::Deny => Arc::new(NonInteractiveDenyGate),
        NonInteractiveMode::Prompt => Arc::new(TtyApprovalGate),
    };

    let options = SupervisorRunOptions {
        config_dir,
        command: args.command,
        approval_gate,
        audit_path_override: args.audit,
        home_dir_override: None,
        secret_backend: None,
        timeout: args.timeout_secs.map(Duration::from_secs),
        enable_shims: args.enable_shims,
        taintlock_bin_override: None,
        upstream_extra_roots: Vec::new(),
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(TaintLockError::io_no_path)?;
    let mut stdout = io::stdout();
    let res = rt.block_on(run_supervised(&cfg, options, &mut stdout));
    rt.shutdown_background();

    let pty_result = res?;
    let code = u8::try_from(pty_result.exit_code).unwrap_or(1);
    Ok(code)
}

fn handle_wrap(args: WrapArgs) -> Result<u8> {
    let cfg = Config::from_file(&args.config)?;
    let target = match args.agent {
        WrapAgentArg::Claude => AgentTarget::Claude,
        WrapAgentArg::Codex => AgentTarget::Codex,
    };
    let command = build_agent_command(target, &args.extra_args);

    if args.dry_run {
        let secret_names: Vec<&str> = cfg.secrets.iter().map(|s| s.name.as_str()).collect();
        println!(
            "wrap dry-run: agent={} command={:?} profile={} auth_mode={:?} intercept_hosts={} tunnel_hosts={} secrets={:?} shims={}",
            target.binary_name(),
            command,
            cfg.profile.name,
            cfg.profile.auth_mode,
            cfg.egress.intercept_hosts.len(),
            cfg.egress.tunnel_hosts.len(),
            secret_names,
            args.enable_shims
        );
        return Ok(0);
    }

    handle_run(RunArgs {
        config: args.config,
        non_interactive: args.non_interactive,
        audit: args.audit,
        timeout_secs: None,
        enable_shims: args.enable_shims,
        command,
    })
}

fn handle_mcp_wrap(args: McpWrapArgs) -> Result<()> {
    if args.rollback {
        let backup = rollback_mcp_config_file(&args.file)?;
        println!(
            "rolled back {} from {}",
            args.file.display(),
            backup.display()
        );
        return Ok(());
    }

    let _cfg = Config::from_file(&args.config)?;
    let taintlock_bin = match args.taintlock_bin {
        Some(p) => p,
        None => env::current_exe().map_err(|err| {
            TaintLockError::CliUsage(format!(
                "failed to determine taintlock binary path: {}",
                err
            ))
        })?,
    };

    let result = wrap_mcp_config_file(&args.file, &taintlock_bin, &args.config, &args.lock)?;
    println!(
        "wrapped {} server(s) in {} (skipped {} already wrapped; backup={})",
        result.wrapped_servers.len(),
        result.target_file.display(),
        result.skipped_already_wrapped.len(),
        result.backup_file.display()
    );
    Ok(())
}

fn handle_mcp_proxy(args: McpProxyArgs) -> Result<()> {
    let cfg = Config::from_file(&args.config)?;
    if args.lock.exists() {
        let _lock = Lockfile::from_file(&args.lock)?;
    }

    let ipc_client = match (env::var(IPC_SOCK_ENV), env::var(IPC_TOKEN_ENV)) {
        (Ok(sock), Ok(tok)) if !sock.is_empty() && !tok.is_empty() => {
            Some(IpcClient::new(sock, tok))
        }
        (Ok(_), Err(_)) | (Err(_), Ok(_)) => {
            return Err(TaintLockError::Mcp(format!(
                "incomplete IPC configuration: both {} and {} must be set",
                IPC_SOCK_ENV, IPC_TOKEN_ENV
            )));
        }
        _ => None,
    };

    let audit_path = args
        .audit
        .clone()
        .unwrap_or_else(|| PathBuf::from(&cfg.audit.path));
    let audit = Some(Arc::new(Mutex::new(AuditLogger::open(&audit_path)?)));

    let pin_gate: Arc<dyn PinApprovalGate> = if args.pin_first_run {
        Arc::new(AutoPinFirstRunGate)
    } else if args.non_interactive == NonInteractiveMode::Deny {
        Arc::new(DenyUnpinnedGate)
    } else {
        Arc::new(TtyPinGate)
    };

    let options = McpProxyOptions {
        server_name: args.name,
        lock_path: args.lock,
        command_override: Some(args.command),
        session_id: env::var("TAINTLOCK_SESSION_ID").unwrap_or_else(|_| "mcp-session".to_string()),
        ipc_client,
        audit,
        pin_gate,
        scrubber: None,
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(TaintLockError::io_no_path)?;
    let result = rt.block_on(McpProxy::run_stdio(&cfg, options));
    // tokio::io::stdin uses a blocking pool thread that cannot be interrupted if
    // the parent has not closed stdin yet; shut down the runtime in background
    // so rug-pull termination exits immediately.
    rt.shutdown_background();
    result
}

fn handle_init(args: InitArgs) -> Result<()> {
    if args.output.exists() && !args.force {
        return Err(TaintLockError::CliUsage(format!(
            "refusing to overwrite existing {} without --force",
            args.output.display()
        )));
    }

    let yaml = match args.profile {
        InitProfile::ApiKey => Config::starter_yaml(AuthMode::ApiKey),
        InitProfile::OauthCompat => Config::starter_yaml(AuthMode::OauthCompat),
        InitProfile::CodexCli => Config::starter_codex_yaml(),
    };
    // Self-check generated manifest before writing so init can never emit invalid policy.
    let _ = Config::from_yaml_str(&yaml)?;

    if let Some(parent) = args.output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|err| TaintLockError::io(parent, err))?;
        }
    }
    fs::write(&args.output, yaml).map_err(|err| TaintLockError::io(&args.output, err))?;
    println!("wrote starter policy to {}", args.output.display());
    Ok(())
}

fn handle_check_repo(args: CheckRepoArgs) -> Result<()> {
    if let Some(config_path) = &args.config {
        let _cfg = Config::from_file(config_path)?;
    }

    let lockfile = match &args.lock {
        Some(lp) => Some(Lockfile::from_file(lp)?),
        None => {
            let default_lock = args.path.join(DEFAULT_LOCK_PATH);
            if default_lock.exists() {
                Some(Lockfile::from_file(&default_lock)?)
            } else {
                None
            }
        }
    };

    let findings = scan_repository(&args.path, lockfile.as_ref())?;
    if findings.is_empty() {
        println!(
            "repository check clean ({}): 0 findings",
            args.path.display()
        );
        return Ok(());
    }

    for f in &findings {
        eprintln!(
            "[{}] {}: {} ({})",
            f.severity, f.path, f.message, f.category
        );
    }
    Err(TaintLockError::RepoScan(format!(
        "detected {} security finding(s) in {}",
        findings.len(),
        args.path.display()
    )))
}

fn handle_audit(args: AuditArgs) -> Result<()> {
    match args.action {
        AuditSubcommand::Verify { path } => {
            let report = verify_audit_log(&path)?;
            match report.head_hash {
                Some(head) => println!(
                    "audit log verified: {} records, head_hash={}",
                    report.record_count, head
                ),
                None => println!("audit log verified: 0 records (empty log)"),
            }
            Ok(())
        }
    }
}

fn handle_validate(args: ValidateArgs) -> Result<()> {
    let cfg = Config::from_file(&args.config)?;
    if let Some(lock_path) = &args.lock {
        let lock = Lockfile::from_file(lock_path)?;
        println!(
            "policy valid (profile={}, auth_mode={:?}); lockfile valid ({} servers pinned)",
            cfg.profile.name,
            cfg.profile.auth_mode,
            lock.servers.len()
        );
    } else {
        println!(
            "policy valid (profile={}, auth_mode={:?})",
            cfg.profile.name, cfg.profile.auth_mode
        );
    }
    Ok(())
}
