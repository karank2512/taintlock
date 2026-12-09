use std::fs;
use std::path::{Path, PathBuf};

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::audit::verify_audit_log;
use crate::config::{AuthMode, Config};
use crate::error::{Result, TaintLockError};
use crate::lockfile::Lockfile;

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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum NonInteractiveMode {
    Deny,
    Prompt,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Path to the strict taintlock.yaml policy manifest.
    #[arg(short, long, default_value = DEFAULT_CONFIG_PATH)]
    pub config: PathBuf,

    /// Behavior when a tainted Tier 1 sink requires approval without an interactive TTY.
    #[arg(long, value_enum, default_value_t = NonInteractiveMode::Prompt)]
    pub non_interactive: NonInteractiveMode,

    /// Command and arguments to execute under supervision.
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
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

    /// Child MCP server command and arguments.
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum InitProfile {
    ApiKey,
    OauthCompat,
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

pub fn run_from_env() -> Result<()> {
    let cli = Cli::parse();
    dispatch(cli)
}

pub fn dispatch(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Run(args) => handle_run(args),
        Commands::McpProxy(args) => handle_mcp_proxy(args),
        Commands::Init(args) => handle_init(args),
        Commands::CheckRepo(args) => handle_check_repo(args),
        Commands::Audit(args) => handle_audit(args),
        Commands::Validate(args) => handle_validate(args),
    }
}

fn handle_run(args: RunArgs) -> Result<()> {
    let _cfg = Config::from_file(&args.config)?;
    let _ = (&args.command, args.non_interactive);
    Err(TaintLockError::NotImplemented {
        command: "run".to_string(),
        planned_day: "Days 4 to 5 (MCP proxy and OS confinement wiring)".to_string(),
    })
}

fn handle_mcp_proxy(args: McpProxyArgs) -> Result<()> {
    let _cfg = Config::from_file(&args.config)?;
    if args.lock.exists() {
        let _lock = Lockfile::from_file(&args.lock)?;
    }
    let _ = (&args.name, &args.command);
    Err(TaintLockError::NotImplemented {
        command: "mcp-proxy".to_string(),
        planned_day: "Day 4 (stdio JSON-RPC proxy and runtime SHA-256 pinning)".to_string(),
    })
}

fn handle_init(args: InitArgs) -> Result<()> {
    if args.output.exists() && !args.force {
        return Err(TaintLockError::CliUsage(format!(
            "refusing to overwrite existing {} without --force",
            args.output.display()
        )));
    }

    let auth_mode = match args.profile {
        InitProfile::ApiKey => AuthMode::ApiKey,
        InitProfile::OauthCompat => AuthMode::OauthCompat,
    };
    let yaml = Config::starter_yaml(auth_mode);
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
    if !Path::new(&args.path).exists() {
        return Err(TaintLockError::CliUsage(format!(
            "repository path {} does not exist",
            args.path.display()
        )));
    }
    Err(TaintLockError::NotImplemented {
        command: "check-repo".to_string(),
        planned_day: "Day 5 (static repository pre-flight detector)".to_string(),
    })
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
