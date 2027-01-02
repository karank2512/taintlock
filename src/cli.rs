use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::audit::{absolute, explain_audit_entry, verify_audit_log, AuditLogger};
use crate::boxinit;
use crate::compose::{self, ComposeRender};
use crate::config::{AuthMode, Config, SandboxMode};
use crate::demo::{
    handle_demo, run_demo_client, run_demo_mcp_server, run_demo_receiver, DemoArgs, DemoClientArgs,
    DemoServerArgs,
};
use crate::error::{Result, TaintLockError};
use crate::hook_adapter::{self, HookAdapterArgs};
use crate::hook_guard::{self, HookGuard, HookGuardOptions, HookLaunch, HookManifest};
use crate::hook_policy::HookVendor;
use crate::ipc::{IpcClient, IPC_SOCK_ENV, IPC_TOKEN_ENV};
use crate::local_reader::{ScopedReader, COVERAGE_NOTE};
use crate::lockfile::{sha256_hex, Lockfile};
use crate::mcp::{
    AutoPinFirstRunGate, DenyUnpinnedGate, McpProxy, McpProxyOptions, PinApprovalGate, TtyPinGate,
};
use crate::pending::{
    self as pending_flow, refuse_inside_session, HoldConfig, Operator, PendingHoldGate,
    PendingStore, SystemClock, DEFAULT_TTL_MS, LEDGER_FILE, MOCK_SINK_KIND, SIMULATED,
    SIMULATED_LABEL,
};
use crate::preflight::{auth_warning, report_host, require_host_prerequisite};
use crate::ptywrap::{run_supervised, ShellEnforcement, SupervisorRunOptions};
use crate::replay::{handle_replay, ReplayArgs};
use crate::reposcan::scan_repository;
use crate::sandbox::{apply_landlock_and_exec, checked_workspace};
use crate::shims::execute_shim;
use crate::taint::{ApprovalGate, NonInteractiveDenyGate, TtyApprovalGate};
use crate::vault_env::{
    self, Handoff, ProcessEnv, VaultLaunch, VaultPlan, VaultRunOptions, EXEC_SUBCOMMAND,
};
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
    /// Check the policy and host prerequisites without starting a command.
    Doctor(DoctorArgs),
    /// Ergonomic wrapper launching Claude Code or Codex CLI under TaintLock supervision.
    Wrap(WrapArgs),
    /// Wrap or roll back an MCP config JSON file so servers run through taintlock mcp-proxy.
    McpWrap(McpWrapArgs),
    /// Report one vendor hook event to the supervisor. Run by the vendor CLI, not by hand.
    /// Exits 0 with no output if the event was recorded, and 2 with a reason if it was not.
    HookAdapter(HookAdapterArgs),
    /// Generate or check the pinned hook configuration used by `run --require-hooks`.
    HookConfig(HookConfigArgs),
    /// Wrap an MCP stdio server with SHA-256 tools/list pinning and shared taint tracking.
    McpProxy(McpProxyArgs),
    /// Generate a strict starter taintlock.yaml policy file.
    Init(InitArgs),
    /// Read one workspace file and record that it was opened, returned and supplied. Opt-in:
    /// files an agent opens directly are not observed.
    ReadFile(ReadFileArgs),
    /// Scan a repository for risky MCP, editor task, or git hook configurations.
    CheckRepo(CheckRepoArgs),
    /// Inspect and verify hash-chained JSONL audit logs.
    Audit(AuditArgs),
    /// Strictly validate taintlock.yaml (and optionally taintlock.lock) and exit non-zero on error.
    Validate(ValidateArgs),
    /// Inspect and decide SIMULATED pending actions held by `run --non-interactive hold`.
    /// `approve` records a decision. A successful first `resume` appends one local SIMULATED line.
    /// No external tool is executed.
    Pending(PendingArgs),
    /// Compare trusted and untrusted MCP sources through the real supervisor (OFFLINE SIMULATION).
    /// Uses a deterministic client and a local mock receiver. Nothing is sent.
    Demo(DemoArgs),
    /// Read-only morning review: what changed, what still needs you, what happened after
    /// approval, and which evidence is missing. Never writes, approves or resumes anything.
    Review(ReviewArgs),
    /// EXPERIMENTAL: check offline whether a recorded policy reproduces its recorded verdicts, and
    /// which of them another policy would change. Reads files only; runs and sends nothing.
    /// Exits 3 if a verdict was not reproduced and 4 if nothing could be compared.
    Replay(ReplayArgs),
    /// Internal Linux Landlock self-confinement helper invoked by `taintlock run`.
    #[command(name = "__landlock-exec", hide = true)]
    LandlockExec(LandlockExecArgs),
    /// Internal forwarder inside the namespace box of compose mode.
    #[command(name = "__box-init", hide = true)]
    BoxInit(BoxInitArgs),
    /// Internal probe that takes the command's place in the trial of compose mode.
    #[command(name = "__box-probe", hide = true)]
    BoxProbe(BoxProbeArgs),
    /// Internal session-only PATH shim helper for git/gh/ssh taint gating.
    #[command(name = "__shim", hide = true)]
    Shim(ShimArgs),
    /// Internal second half of `run --vault`, started without the captured values in its environment.
    #[command(name = EXEC_SUBCOMMAND, hide = true)]
    VaultExec(VaultExecArgs),
    /// Internal `taintlock demo` fixture: local stdio MCP server.
    #[command(name = "__demo-mcp-server", hide = true)]
    DemoMcpServer(DemoServerArgs),
    /// Internal `taintlock demo` fixture: deterministic client.
    #[command(name = "__demo-client", hide = true)]
    DemoClient(DemoClientArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum NonInteractiveMode {
    Deny,
    Prompt,
    /// Refuse in-session (shim exit 75) and persist a SIMULATED record for review.
    /// Only for `taintlock run`. Requires --pending-dir and --mock-sink-dir.
    Hold,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum WrapAgentArg {
    Claude,
    Codex,
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Path to the strict taintlock.yaml policy manifest.
    #[arg(short, long, default_value = DEFAULT_CONFIG_PATH)]
    pub config: PathBuf,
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

    /// Directory for SIMULATED records (`--non-interactive hold` only). Must be outside
    /// the policy workspace and temporary directory. Kernel write confinement is unverified.
    #[arg(long)]
    pub pending_dir: Option<PathBuf>,

    /// Local SIMULATED mock sink directory bound to every held record (`--non-interactive
    /// hold` only). Must be outside the workspace, the temporary directory and the pending
    /// directory. A successful first `resume` appends one line to `mock-sink-ledger.jsonl`.
    #[arg(long, alias = "sink-dir")]
    pub mock_sink_dir: Option<PathBuf>,

    /// Milliseconds a held action stays approvable, measured from its first submission
    /// (`--non-interactive hold` only; 1000..=86400000; default 86400000).
    #[arg(long)]
    pub pending_ttl_ms: Option<u64>,

    /// Stable job key (`--non-interactive hold` only). A later hold of a different proposal
    /// under the same key supersedes the earlier one, which becomes `changed`.
    #[arg(long)]
    pub job_key: Option<String>,

    /// Refuse to start unless the kernel enforces every requested confinement right (Linux).
    /// Always on with --require-hooks.
    #[arg(long, default_value_t = false)]
    pub strict_sandbox: bool,

    /// How the command is confined. Without this option the policy's `sandbox.mode` decides.
    #[arg(long, value_enum)]
    pub sandbox_mode: Option<SandboxModeArg>,

    /// Require this vendor's hooks. Checks the files named in --hook-manifest before the command
    /// starts and refuses every sink until the vendor's session start hook reports.
    #[arg(long, value_enum, requires = "hook_manifest")]
    pub require_hooks: Option<HookVendor>,

    /// Manifest written by `taintlock hook-config emit`. Must be outside the workspace.
    #[arg(long, requires = "require_hooks")]
    pub hook_manifest: Option<PathBuf>,

    /// Milliseconds to wait for the session start hook before the session is stopped.
    #[arg(long, requires = "require_hooks", default_value_t = 30_000,
          value_parser = clap::value_parser!(u64).range(100..=600_000))]
    pub hook_start_timeout_ms: u64,

    /// With --require-hooks, start a command that is not the vendor binary pinned in the manifest.
    /// The hook checks stay the same, but the session is recorded as ineligible for qualification.
    #[arg(long, requires = "require_hooks", default_value_t = false)]
    pub hook_arbitrary_command: bool,

    #[command(flatten)]
    pub vault: VaultArgs,

    /// Command and arguments to execute under supervision.
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Clone, Default, Args)]
pub struct VaultArgs {
    /// Keep real credentials out of the command. Each vaulted name is set to a random phantom token
    /// in the command's environment. TaintLock swaps in the real value only inside its own outbound
    /// proxy, only for an allowlisted host that the secret is bound to, and only when the session's
    /// taint policy allows it. A session taints itself: a GET to a host outside
    /// taint.trusted_read_hosts counts as an untrusted read, so the second request of a `git clone`
    /// or a second `gh` call is refused under `deny` and asked about under `prompt`.
    #[arg(long, default_value_t = false)]
    pub vault: bool,

    /// Capture this variable of the calling shell. Repeatable.
    #[arg(long, value_name = "NAME")]
    pub vault_env: Vec<String>,

    /// Capture every KEY=VALUE pair of this dotenv file, which the command must not be able to
    /// read. Repeatable.
    #[arg(long, value_name = "PATH")]
    pub vault_env_file: Vec<PathBuf>,

    /// Do not capture or bind provider keys by their usual names.
    #[arg(long, default_value_t = false)]
    pub vault_no_presets: bool,

    /// Print what would be captured and what each name could be used for, then exit. Names only.
    #[arg(long, default_value_t = false)]
    pub vault_plan: bool,

    /// Start although the command can read another copy of this name's value. The vault guarantees
    /// then do not apply to it. Repeatable.
    #[arg(long, value_name = "NAME")]
    pub vault_accept_readable: Vec<String>,

    /// Add a scoped preset: github-api-write=OWNER/REPO, github-api-write=* or
    /// github-git-basic=OWNER/REPO. Repeatable. Many `gh` commands need github-api-write=*.
    #[arg(long, value_name = "PRESET=SCOPE")]
    pub vault_preset: Vec<String>,

    /// Basic user name of the github-git-basic preset. The default is x-access-token.
    #[arg(long, value_name = "USER")]
    pub vault_git_username: Option<String>,

    /// Keep this name usable for a model host after the session has read untrusted content.
    /// Repeatable.
    #[arg(long, value_name = "NAME")]
    pub vault_tier0_credential: Vec<String>,
}

impl VaultArgs {
    fn options(&self) -> Result<VaultRunOptions> {
        let files = self.vault_env_file.iter();
        Ok(VaultRunOptions {
            captures: self.vault_env.clone(),
            env_files: files.map(|path| absolute(path)).collect::<Result<_>>()?,
            no_presets: self.vault_no_presets,
            preset_opt_in: self.vault_preset.clone(),
            git_username: self.vault_git_username.clone(),
            tier0_credentials: self.vault_tier0_credential.clone(),
            accept_readable: self.vault_accept_readable.clone(),
        })
    }

    /// Whether the session is a vault session. Settings for one are an error in any other.
    fn mode(&self, cfg: &Config) -> Result<bool> {
        if self.vault || cfg.vault.as_ref().is_some_and(|vault| vault.enabled) {
            return Ok(true);
        }
        match self.vault_plan || self.options()? != VaultRunOptions::default() {
            true => Err(TaintLockError::CliUsage(
                "the --vault-* options need --vault, or vault.enabled: true in the policy"
                    .to_string(),
            )),
            false => Ok(false),
        }
    }
}

#[derive(Debug, Args)]
pub struct VaultExecArgs {
    /// Inherited descriptor with the captured values.
    #[arg(long, hide = true)]
    pub handoff_fd: i32,

    /// The command line of the first half, without its program name.
    #[arg(last = true)]
    pub arguments: Vec<OsString>,
}

/// Which half of a vault session this process is. Any other session has the first one only.
enum Stage {
    First,
    Sealed(Handoff),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SandboxModeArg {
    /// Seatbelt on macOS, Landlock on Linux.
    Default,
    /// Experimental, Linux only: a bubblewrap namespace box, with Claude Code's own sandbox inside
    /// it for shell commands.
    ComposeBwrap,
}

impl From<SandboxModeArg> for SandboxMode {
    fn from(mode: SandboxModeArg) -> Self {
        match mode {
            SandboxModeArg::Default => Self::Default,
            SandboxModeArg::ComposeBwrap => Self::ComposeBwrap,
        }
    }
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

    /// Refuse to start unless the kernel enforces every requested confinement right (Linux).
    #[arg(long, default_value_t = false)]
    pub strict_sandbox: bool,

    /// How the agent is confined. Without this option the policy's `sandbox.mode` decides.
    #[arg(long, value_enum)]
    pub sandbox_mode: Option<SandboxModeArg>,

    /// Require the agent's hooks, pinned by this manifest from `taintlock hook-config emit`.
    #[arg(long)]
    pub require_hooks: Option<PathBuf>,

    /// Validate policy and print the supervised launch plan without executing the agent binary.
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,

    #[command(flatten)]
    pub vault: VaultArgs,

    /// Extra arguments forwarded to the coding agent.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub extra_args: Vec<String>,
}

#[derive(Debug, Args)]
pub struct HookConfigArgs {
    #[command(subcommand)]
    pub action: HookConfigSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum HookConfigSubcommand {
    /// Write a hook configuration and its manifest as new read-only files. Changes no vendor
    /// settings: pass the Claude file with --settings, and have an administrator install the
    /// Codex file.
    Emit {
        #[arg(long, value_enum)]
        vendor: HookVendor,
        /// Existing directory outside the workspace.
        #[arg(long)]
        output_dir: PathBuf,
        /// Installed taintlock binary the hooks will run (defaults to this executable).
        #[arg(long)]
        taintlock_bin: Option<PathBuf>,
        /// Absolute path the configuration will be installed at, if not --output-dir.
        #[arg(long)]
        install_path: Option<PathBuf>,
        /// Vendor CLI to pin by path and digest. `run --require-hooks` starts no other program
        /// unless --hook-arbitrary-command is given.
        #[arg(long)]
        vendor_bin: Option<PathBuf>,
        /// Also turn off shell commands in the text of skills. Claude Code only, and meant for a
        /// policy with `shell_network_write: deny`.
        #[arg(long)]
        deny_shell: bool,
        /// Also turn Claude Code's own shell sandbox on and strict, for a session with
        /// `--sandbox-mode compose-bwrap` under the policy named by --config.
        #[arg(long, requires_all = ["config", "vendor_bin"])]
        compose_sandbox: bool,
        /// Policy whose denied paths go into the settings. Emit again after changing it.
        #[arg(short, long, requires = "compose_sandbox")]
        config: Option<PathBuf>,
    },
    /// Check the files named in a manifest and the settings around a workspace.
    Verify {
        #[arg(long)]
        manifest: PathBuf,
        /// Project directory the vendor will run in.
        #[arg(long)]
        workspace: PathBuf,
    },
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
pub struct ReadFileArgs {
    /// Path to the strict taintlock.yaml policy manifest.
    #[arg(short, long, default_value = DEFAULT_CONFIG_PATH)]
    pub config: PathBuf,

    /// File to read, relative to the policy workspace.
    #[arg(short, long)]
    pub path: PathBuf,

    /// Optional override path for the hash-chained JSONL audit log.
    #[arg(long)]
    pub audit: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct BoxInitArgs {
    /// Path to the specification written by the supervisor.
    #[arg(long)]
    pub spec: PathBuf,

    /// Command to start once the ports of the box are bound.
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
pub struct BoxProbeArgs {
    /// Path to the specification written by the supervisor.
    #[arg(long, required_unless_present = "inner")]
    pub spec: Option<PathBuf>,

    /// Report from the nested box instead.
    #[arg(long, conflicts_with = "spec")]
    pub inner: bool,
}

#[derive(Debug, Args)]
pub struct LandlockExecArgs {
    /// Path to the JSON-encoded SandboxSpec written by the supervisor.
    #[arg(long)]
    pub spec: PathBuf,

    /// File that receives a partial enforcement warning instead of stderr.
    #[arg(long)]
    pub warning_file: Option<PathBuf>,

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

    /// Allow external_write and exec tools without a supervisor session (NO write protection).
    #[arg(long, default_value_t = false)]
    pub allow_unsupervised_no_protection: bool,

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
    /// Explain a verified local audit record without printing raw details.
    Explain {
        /// Path to the JSONL audit log file.
        path: PathBuf,
        /// Zero-based record number in that file.
        #[arg(long)]
        seq: u64,
    },
}

#[derive(Debug, Args)]
pub struct ReviewArgs {
    /// Directory holding a retained run. Finds `pending/` (or `pending-store/`),
    /// `audit.jsonl` and `workspace/` (or `ws/`), or the relative paths named by an optional
    /// `review-bundle.json` (`pending_store`, `audit`, `workspace`). Explicit flags win.
    /// Also opens the redacted, read-only snapshot written by `taintlock demo --retain`.
    /// Without --dir, --pending-store or --audit, the current directory is searched.
    #[arg(long)]
    pub dir: Option<PathBuf>,
    /// Pending store written by `run --non-interactive hold`. Optional with --audit or --dir.
    #[arg(long, alias = "pending-dir")]
    pub pending_store: Option<PathBuf>,
    /// Audit log to verify. Adds the source timeline and explains sessions without holds.
    #[arg(long)]
    pub audit: Option<PathBuf>,
    /// Check current drift at the recorded workspace root.
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// Inspect one pending item.
    #[arg(long, conflicts_with_all = ["latest", "list", "session", "window_minutes"])]
    pub id: Option<String>,
    /// Newest matching item (default); without pending items, the newest audited session only.
    #[arg(long, conflicts_with = "list")]
    pub latest: bool,
    /// One compact row per matching item and audited session.
    #[arg(long)]
    pub list: bool,
    /// Restrict to this session.
    #[arg(long, alias = "session-id")]
    pub session: Option<String>,
    /// Restrict to items created, and sessions active, in the last N minutes.
    #[arg(long)]
    pub window_minutes: Option<u64>,
    /// Print a redacted summary for a teammate. It carries no authority to act.
    #[arg(long, conflicts_with = "list")]
    pub handoff: bool,
    /// Shorthand for --format json.
    #[arg(long, conflicts_with = "format")]
    pub json: bool,
    #[arg(
        long,
        default_value = "text",
        default_value_if("json", "true", "json"),
        value_parser = ["text", "json"]
    )]
    pub format: String,
    /// Accepted for scripts. Output is always plain text without colour codes.
    #[arg(long)]
    pub no_color: bool,
}

#[derive(Debug, Args)]
pub struct PendingArgs {
    #[command(subcommand)]
    pub action: PendingSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum PendingSubcommand {
    /// Review one SIMULATED hold and its evidence without changing any records.
    Review {
        #[arg(long, alias = "pending-dir")]
        pending_store: PathBuf,
        #[arg(long, conflicts_with = "latest")]
        id: Option<String>,
        /// Newest matching hold by creation time (default).
        #[arg(long)]
        latest: bool,
        /// Restrict selection to this session.
        #[arg(long, alias = "session-id")]
        session: Option<String>,
        /// Restrict selection to holds created in the last N minutes.
        #[arg(long)]
        window_minutes: Option<u64>,
        /// Check current drift only at the recorded workspace root.
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Verify the chain and look for the matching hold.
        #[arg(long)]
        audit: Option<PathBuf>,
        /// Shorthand for --format json.
        #[arg(long, conflicts_with = "format")]
        json: bool,
        #[arg(
            long,
            default_value = "text",
            default_value_if("json", "true", "json"),
            value_parser = ["text", "json"]
        )]
        format: String,
    },
    /// List SIMULATED pending records and their states (read-only).
    List {
        #[arg(long, alias = "pending-store")]
        pending_dir: PathBuf,
        /// Optional; when given it must equal the mock sink bound at hold.
        #[arg(long, alias = "sink-dir")]
        mock_sink_dir: Option<PathBuf>,
        /// Print canonical JSON instead of text.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Show the exact held proposal, deadline, bindings, workspace digest and local edits
    /// (read-only).
    Show {
        id: String,
        #[arg(long, alias = "pending-store")]
        pending_dir: PathBuf,
        /// Optional; when given it must equal the mock sink bound at hold.
        #[arg(long, alias = "sink-dir")]
        mock_sink_dir: Option<PathBuf>,
        /// Print canonical JSON instead of text.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Record approval only (pending -> approved). Never invokes the SIMULATED mock sink.
    Approve {
        id: String,
        #[arg(long, alias = "pending-store")]
        pending_dir: PathBuf,
        /// The proposal_sha256 printed by `pending show`; binds approval to what was reviewed.
        #[arg(long)]
        proposal_sha256: String,
        /// Must equal the mock sink directory bound at hold.
        #[arg(long, alias = "sink-dir")]
        mock_sink_dir: PathBuf,
    },
    /// Refuse a record (also revokes an unapplied approval). No SIMULATED effect, ever.
    Refuse {
        id: String,
        #[arg(long, alias = "pending-store")]
        pending_dir: PathBuf,
        /// Optional; when given it must equal the mock sink bound at hold.
        #[arg(long, alias = "sink-dir")]
        mock_sink_dir: Option<PathBuf>,
    },
    /// Cancel a record (also revokes an unapplied approval). No SIMULATED effect, ever.
    Cancel {
        id: String,
        #[arg(long, alias = "pending-store")]
        pending_dir: PathBuf,
        /// Optional; when given it must equal the mock sink bound at hold.
        #[arg(long, alias = "sink-dir")]
        mock_sink_dir: Option<PathBuf>,
    },
    /// Revalidate an approved record for local SIMULATED delivery. A successful first
    /// application appends one line to the bound mock sink ledger. Never approves.
    Resume {
        id: String,
        #[arg(long, alias = "pending-store")]
        pending_dir: PathBuf,
        /// Must equal the mock sink directory bound at hold.
        #[arg(long, alias = "sink-dir")]
        mock_sink_dir: PathBuf,
    },
    /// List every line of a SIMULATED mock sink ledger (read-only, never deduplicated).
    SinkList {
        #[arg(long, alias = "sink-dir")]
        mock_sink_dir: PathBuf,
        /// Print canonical JSON instead of text.
        #[arg(long, default_value_t = false)]
        json: bool,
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
    if let Some(code) = hook_adapter::intercept(env::args_os()) {
        return Ok(code);
    }
    if let Some(result) = run_demo_receiver() {
        return result;
    }
    let cli = Cli::parse();
    dispatch(cli)
}

pub fn dispatch(cli: Cli) -> Result<u8> {
    match cli.command {
        Commands::Run(args) => handle_run(args, Stage::First),
        Commands::Doctor(args) => {
            let cfg = validate_preflight_policy(&args.config)?;
            print_preflight(cfg.profile.auth_mode)?;
            Ok(0)
        }
        Commands::Wrap(args) => handle_wrap(args, Stage::First),
        Commands::VaultExec(args) => handle_vault_exec(args),
        Commands::HookAdapter(args) => Ok(hook_adapter::run(&args)),
        Commands::HookConfig(args) => handle_hook_config(args).map(|()| 0),
        Commands::McpWrap(args) => handle_mcp_wrap(args).map(|()| 0),
        Commands::McpProxy(args) => handle_mcp_proxy(args).map(|()| 0),
        Commands::Init(args) => handle_init(args).map(|()| 0),
        Commands::ReadFile(args) => handle_read_file(args).map(|()| 0),
        Commands::CheckRepo(args) => handle_check_repo(args).map(|()| 0),
        Commands::Audit(args) => handle_audit(args).map(|()| 0),
        Commands::Validate(args) => handle_validate(args).map(|()| 0),
        Commands::Pending(args) => handle_pending(args),
        Commands::Review(args) => handle_review(args),
        Commands::Replay(args) => handle_replay(args),
        Commands::LandlockExec(args) => {
            apply_landlock_and_exec(&args.spec, &args.command, args.warning_file.as_deref())
                .map(|()| 0)
        }
        Commands::BoxInit(args) => boxinit::run_init(&args.spec, &args.command),
        Commands::BoxProbe(args) => match args.spec {
            Some(spec) => boxinit::run_probe(&spec),
            None => boxinit::run_inner_probe(),
        },
        Commands::Shim(args) => execute_shim(&args.tool, &args.args),
        Commands::Demo(args) => handle_demo(args),
        Commands::DemoMcpServer(args) => run_demo_mcp_server(args),
        Commands::DemoClient(args) => run_demo_client(args),
    }
}

fn config_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn validate_preflight_policy(path: &Path) -> Result<Config> {
    let cfg = Config::from_file(path).map_err(|_| {
        TaintLockError::CliUsage(
            "could not read or validate the policy; inspect it locally for details".to_string(),
        )
    })?;
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| TaintLockError::Sandbox("HOME environment variable is unset".into()))?;
    checked_workspace(&cfg, config_parent(path), &home)?;
    Ok(cfg)
}

fn print_preflight(auth_mode: AuthMode) -> Result<()> {
    let (description, outcome) = report_host();
    if let Some(warning) = auth_warning(auth_mode) {
        println!("policy: valid (YAML/schema only); {description}\n{warning}");
    } else {
        println!("policy: valid; {description}");
    }
    outcome
}

/// Read the policy once, with the digest of exactly the bytes that were read.
fn load_policy(path: &Path) -> Result<(Config, String)> {
    let raw = fs::read_to_string(path).map_err(|err| TaintLockError::io(path, err))?;
    Ok((Config::from_yaml_str(&raw)?, sha256_hex(raw.as_bytes())))
}

fn home_dir() -> Result<PathBuf> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| TaintLockError::Sandbox("HOME environment variable is unset".into()))
}

/// The second half of a vault session. It takes the values over before it does anything else.
fn handle_vault_exec(args: VaultExecArgs) -> Result<u8> {
    let owner = nix::unistd::geteuid().as_raw();
    let handoff = vault_env::read_handoff(args.handoff_fd, owner)?;
    let arguments = std::iter::once(OsString::from("taintlock")).chain(args.arguments);
    let cli = Cli::try_parse_from(arguments)
        .map_err(|_| TaintLockError::CliUsage("the vault handoff names no session".to_string()))?;
    match cli.command {
        Commands::Run(args) => handle_run(args, Stage::Sealed(handoff)),
        Commands::Wrap(args) => handle_wrap(args, Stage::Sealed(handoff)),
        _ => Err(TaintLockError::CliUsage(
            "the vault handoff names no session".to_string(),
        )),
    }
}

/// Take the captured values out of this process before anything else is started. For a vault
/// session this returns only after `--vault-plan`, or with an error.
fn enter_vault(
    config: &Path,
    vault: &VaultArgs,
    sandbox_mode: Option<SandboxModeArg>,
) -> Result<Option<u8>> {
    let (cfg, policy_sha256) = load_policy(config)?;
    if !vault.mode(&cfg)? {
        return Ok(None);
    }
    let plan = vault_plan(&cfg, config, vault)?;
    if vault.vault_plan {
        print!("{}", plan.render(&cfg));
        return Ok(Some(0));
    }
    let compose = compose::requested(sandbox_mode.map(Into::into), cfg.sandbox.mode)?;
    plan.check_keychain(compose.is_some())?;
    let exe = env::current_exe().map_err(TaintLockError::io_no_path)?;
    let arguments: Vec<_> = env::args_os().collect();
    match vault_env::seal_and_reexec(&plan, &policy_sha256, &exe, &arguments)? {}
}

fn vault_plan(cfg: &Config, config: &Path, vault: &VaultArgs) -> Result<VaultPlan> {
    let base_dir = config_parent(config);
    VaultPlan::resolve(cfg, &vault.options()?, &ProcessEnv, base_dir, &home_dir()?)
}

fn handle_run(mut args: RunArgs, stage: Stage) -> Result<u8> {
    if let Stage::First = stage {
        if let Some(code) = enter_vault(&args.config, &args.vault, args.sandbox_mode)? {
            return Ok(code);
        }
    }
    // Fixed once, so that every later check and the log itself mean the same file.
    args.audit = args.audit.as_deref().map(absolute).transpose()?;
    let (cfg, policy_sha256) = load_policy(&args.config)?;
    cfg.warn_reserved();
    let vault = match (stage, args.vault.mode(&cfg)?) {
        (Stage::Sealed(handoff), true) if handoff.policy_sha256 == policy_sha256 => {
            Some(VaultLaunch {
                options: args.vault.options()?,
                env: Arc::new(handoff.env),
                expected_binding_sha256: Some(handoff.binding_sha256),
            })
        }
        (Stage::First, false) => None,
        _ => {
            return Err(TaintLockError::Vault(
                "the policy changed while the session was starting".to_string(),
            ))
        }
    };
    let compose = compose::requested(args.sandbox_mode.map(Into::into), cfg.sandbox.mode)?;
    if compose.is_none() {
        if let Some(notice) = compose::unused_keys_notice(&cfg) {
            eprintln!("{notice}");
        }
    }
    require_host_prerequisite()?;
    let config_dir = config_parent(&args.config).to_path_buf();

    if args.non_interactive != NonInteractiveMode::Hold
        && (args.pending_dir.is_some()
            || args.mock_sink_dir.is_some()
            || args.pending_ttl_ms.is_some()
            || args.job_key.is_some())
    {
        return Err(TaintLockError::CliUsage(
            "SIMULATED hold mode: --pending-dir, --mock-sink-dir, --pending-ttl-ms and --job-key are only valid with --non-interactive hold"
                .to_string(),
        ));
    }

    let approval_gate: Arc<dyn ApprovalGate> = match args.non_interactive {
        NonInteractiveMode::Deny => Arc::new(NonInteractiveDenyGate),
        NonInteractiveMode::Prompt => Arc::new(TtyApprovalGate),
        NonInteractiveMode::Hold => {
            let pending_dir = args.pending_dir.clone().ok_or_else(|| {
                TaintLockError::CliUsage(
                    "SIMULATED hold mode needs --pending-dir outside the workspace".to_string(),
                )
            })?;
            let mock_sink_dir = args.mock_sink_dir.clone().ok_or_else(|| {
                TaintLockError::CliUsage(
                    "SIMULATED hold mode needs --mock-sink-dir outside the workspace".to_string(),
                )
            })?;
            let home = env::var_os("HOME").map(PathBuf::from).ok_or_else(|| {
                TaintLockError::Sandbox("HOME environment variable is unset".into())
            })?;
            let workspace = checked_workspace(&cfg, &config_dir, &home)?;
            let audit_path = args.audit.clone().unwrap_or_else(|| {
                let p = PathBuf::from(&cfg.audit.path);
                if p.is_absolute() {
                    p
                } else {
                    config_dir.join(p)
                }
            });
            let audit_path = absolute(&audit_path)?;
            // The session-start workspace manifest is taken here, before the child spawns.
            // The session temporary root is created under the process temp dir.
            Arc::new(PendingHoldGate::new(
                HoldConfig {
                    pending_dir,
                    mock_sink_dir,
                    workspace,
                    tmp_root: env::temp_dir(),
                    audit_path: Some(audit_path),
                    ttl_ms: args.pending_ttl_ms.unwrap_or(DEFAULT_TTL_MS),
                    job_key: args.job_key.clone(),
                },
                Box::new(SystemClock),
            )?)
        }
    };

    let hook_guard = args
        .require_hooks
        .zip(args.hook_manifest)
        .map(|(vendor, manifest)| HookGuardOptions {
            start_timeout: Duration::from_millis(args.hook_start_timeout_ms),
            launch: if args.hook_arbitrary_command {
                HookLaunch::ArbitraryCommand
            } else {
                HookLaunch::PinnedVendor
            },
            ..HookGuardOptions::new(vendor, manifest)
        });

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
        strict_sandbox: args.strict_sandbox,
        hook_guard,
        compose,
        vault,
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

fn handle_wrap(args: WrapArgs, stage: Stage) -> Result<u8> {
    let target = match args.agent {
        WrapAgentArg::Claude => AgentTarget::Claude,
        WrapAgentArg::Codex => AgentTarget::Codex,
    };

    if args.non_interactive == NonInteractiveMode::Hold {
        return Err(TaintLockError::CliUsage(
            "SIMULATED hold mode is only supported by `taintlock run` with --pending-dir and --mock-sink-dir".to_string(),
        ));
    }

    if !args.dry_run {
        if let Stage::First = stage {
            if let Some(code) = enter_vault(&args.config, &args.vault, args.sandbox_mode)? {
                return Ok(code);
            }
        }
    }

    let mut command = build_agent_command(target, &args.extra_args);
    let vendor = match args.agent {
        WrapAgentArg::Claude => HookVendor::Claude,
        WrapAgentArg::Codex => HookVendor::Codex,
    };
    let guard = match args.require_hooks.clone() {
        Some(path) => Some(plan_hook_guard(&args.config, vendor, path, &mut command)?),
        None => None,
    };

    if args.dry_run {
        let cfg = validate_preflight_policy(&args.config)?;
        let shell_policy = cfg.taint.on_untrusted_read.shell_network_write;
        let compose = compose::requested(args.sandbox_mode.map(Into::into), cfg.sandbox.mode)?;
        let enforcement = ShellEnforcement::for_mode(
            compose.is_some(),
            shell_policy,
            guard.as_ref().map(|guard| (vendor, guard.launch())),
            args.enable_shims,
        )?;
        enforcement.check_configuration(guard.as_ref())?;
        if compose.is_some() {
            if let Some(guard) = &guard {
                guard.check_compose(&cfg, config_parent(&args.config))?;
            }
        }
        if let Some(notice) = enforcement.notice(shell_policy) {
            eprintln!("{notice}");
        }
        println!(
            "wrap dry-run: agent={} shims={}",
            target.binary_name(),
            args.enable_shims
        );
        if compose.is_some() {
            println!("sandbox_mode=compose_bwrap: bubblewrap trial not run");
        }
        if guard.is_some() {
            println!("hooks: pinned files and settings layers match; hook delivery not checked");
        }
        if args.vault.mode(&cfg)? {
            print!(
                "{}",
                vault_plan(&cfg, &args.config, &args.vault)?.render(&cfg)
            );
        }
        print_preflight(cfg.profile.auth_mode)?;
        return Ok(0);
    }

    let run = RunArgs {
        config: args.config,
        non_interactive: args.non_interactive,
        audit: args.audit,
        timeout_secs: None,
        enable_shims: args.enable_shims,
        pending_dir: None,
        mock_sink_dir: None,
        pending_ttl_ms: None,
        job_key: None,
        strict_sandbox: args.strict_sandbox,
        sandbox_mode: args.sandbox_mode,
        require_hooks: guard.is_some().then_some(vendor),
        hook_manifest: args.require_hooks,
        hook_start_timeout_ms: 30_000,
        hook_arbitrary_command: false,
        vault: args.vault,
        command,
    };
    handle_run(run, stage)
}

/// Add the pinned settings to a Claude command if they are not administrator configuration, then
/// make the checks `run` will repeat.
fn plan_hook_guard(
    config: &Path,
    vendor: HookVendor,
    manifest_path: PathBuf,
    command: &mut Vec<String>,
) -> Result<HookGuard> {
    let cfg = Config::from_file(config)?;
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| TaintLockError::Sandbox("HOME environment variable is unset".into()))?;
    let workspace = checked_workspace(&cfg, config_parent(config), &home)?;
    let options = HookGuardOptions::new(vendor, manifest_path);
    let pinned = HookManifest::load(&options.manifest_path, &workspace)?.config_path;
    if vendor == HookVendor::Claude
        && pinned != hook_guard::managed_config_path(vendor, &options.managed_root)
    {
        command.splice(
            1..1,
            [
                "--settings".to_string(),
                pinned.to_string_lossy().into_owned(),
            ],
        );
    }
    HookGuard::preflight(options, command, &workspace, &home)
}

fn handle_hook_config(args: HookConfigArgs) -> Result<()> {
    match args.action {
        HookConfigSubcommand::Emit {
            vendor,
            output_dir,
            taintlock_bin,
            install_path,
            vendor_bin,
            deny_shell,
            compose_sandbox: _,
            config,
        } => {
            let bin = match taintlock_bin {
                Some(path) => path,
                None => env::current_exe().map_err(TaintLockError::io_no_path)?,
            };
            let render = config
                .map(|config| compose_render(&config, &output_dir))
                .transpose()?;
            let (manifest_path, manifest) = hook_guard::emit(
                vendor,
                &bin,
                &output_dir,
                install_path.as_deref(),
                vendor_bin.as_deref(),
                deny_shell,
                render.as_ref(),
            )?;
            println!(
                "wrote {} hook configuration for {}\nconfig_sha256: {}\nmanifest: {}",
                vendor.as_str(),
                manifest.config_path.display(),
                manifest.config_sha256,
                manifest_path.display()
            );
            match manifest.vendor_bin {
                Some(pinned) => println!("vendor binary: {}", pinned.path.display()),
                None => println!("vendor binary: not pinned; `run --require-hooks` will refuse it"),
            }
        }
        HookConfigSubcommand::Verify {
            manifest,
            workspace,
        } => {
            let workspace =
                fs::canonicalize(&workspace).map_err(|err| TaintLockError::io(&workspace, err))?;
            let home = env::var_os("HOME").map(PathBuf::from).ok_or_else(|| {
                TaintLockError::Sandbox("HOME environment variable is unset".into())
            })?;
            let loaded = HookManifest::load(&manifest, &workspace)?;
            HookGuard::verify_files(
                HookGuardOptions::new(loaded.vendor, manifest),
                &workspace,
                &home,
            )?;
            println!(
                "{} hook files and settings layers match; this does not show that the vendor runs them",
                loaded.vendor.as_str()
            );
        }
    }
    Ok(())
}

/// What the vendor settings deny for a policy, with the manifest that `emit` will write.
fn compose_render(config: &Path, output_dir: &Path) -> Result<ComposeRender> {
    let cfg = Config::from_file(config)?;
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| TaintLockError::Sandbox("HOME environment variable is unset".into()))?;
    let base_dir = config_parent(config);
    let workspace = checked_workspace(&cfg, base_dir, &home)?;
    let output_dir =
        fs::canonicalize(output_dir).map_err(|err| TaintLockError::io(output_dir, err))?;
    let manifest = output_dir.join(hook_guard::MANIFEST_FILE);
    ComposeRender::from_policy(&cfg, &workspace, base_dir, &home, &manifest)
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
    println!(
        "note: taint tracking and write blocking require starting your client under `taintlock run`; outside `taintlock run`, mcp-proxy refuses external_write and exec tools."
    );
    Ok(())
}

fn ipc_client_from_env() -> Result<Option<IpcClient>> {
    match (env::var(IPC_SOCK_ENV), env::var(IPC_TOKEN_ENV)) {
        (Ok(sock), Ok(tok)) if !sock.is_empty() && !tok.is_empty() => {
            Ok(Some(IpcClient::new(sock, tok)))
        }
        (Ok(_), Err(_)) | (Err(_), Ok(_)) => Err(TaintLockError::Mcp(format!(
            "incomplete IPC configuration: both {} and {} must be set",
            IPC_SOCK_ENV, IPC_TOKEN_ENV
        ))),
        _ => Ok(None),
    }
}

fn handle_read_file(args: ReadFileArgs) -> Result<()> {
    let cfg = Config::from_file(&args.config)?;
    let config_dir = config_parent(&args.config);
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| TaintLockError::Sandbox("HOME environment variable is unset".into()))?;
    let audit_path = args
        .audit
        .unwrap_or_else(|| config_dir.join(&cfg.audit.path));
    let reader = ScopedReader::new(
        &cfg,
        config_dir,
        &home,
        env::var("TAINTLOCK_SESSION_ID").unwrap_or_else(|_| "read-file".to_string()),
        Arc::new(Mutex::new(AuditLogger::open(&audit_path)?)),
        ipc_client_from_env()?,
    )?;
    eprintln!("taintlock note: {COVERAGE_NOTE}");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(TaintLockError::io_no_path)?;
    let read = rt.block_on(reader.read(&args.path))?;
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(&read.bytes)
        .and_then(|()| stdout.flush())
        .map_err(TaintLockError::io_no_path)?;
    reader.record_supplied(&read)
}

fn handle_mcp_proxy(args: McpProxyArgs) -> Result<()> {
    let cfg = Config::from_file(&args.config)?;
    if args.lock.exists() {
        let _lock = Lockfile::from_file(&args.lock)?;
    }

    let ipc_client = ipc_client_from_env()?;

    let audit_path = args
        .audit
        .clone()
        .unwrap_or_else(|| PathBuf::from(&cfg.audit.path));
    let audit = Some(Arc::new(Mutex::new(AuditLogger::open(&audit_path)?)));

    let pin_gate: Arc<dyn PinApprovalGate> = if args.pin_first_run {
        Arc::new(AutoPinFirstRunGate)
    } else if args.non_interactive != NonInteractiveMode::Prompt {
        // `hold` has no meaning for MCP pinning; it fails closed like `deny`.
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
        allow_unsupervised_no_protection: args.allow_unsupervised_no_protection,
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
        AuditSubcommand::Explain { path, seq } => {
            println!("{}", explain_audit_entry(&path, seq)?);
            Ok(())
        }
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

fn print_outcome(outcome: &pending_flow::PendingOutcome) -> u8 {
    let code = outcome.exit_code();
    let line = format!("SIMULATED pending: {}", outcome.message());
    if code == 0 || code == 3 {
        println!("{line}");
    } else {
        eprintln!("{line}");
    }
    code
}

fn print_json(value: &serde_json::Value) -> Result<()> {
    println!("{}", crate::lockfile::canonical_json_string(value)?);
    Ok(())
}

fn handle_review(args: ReviewArgs) -> Result<u8> {
    use pending_flow::experience;
    let request = experience::Request {
        dir: args.dir,
        store: args.pending_store,
        audit: args.audit,
        workspace: args.workspace,
        id: args.id,
        latest: args.latest,
        list: args.list,
        session: args.session,
        minutes: args.window_minutes,
    };
    // The reader's own temporary directory is irrelevant to a read, so it is not bound here.
    let view = experience::build(request, &Operator::new(&SystemClock))?;
    let json = args.format == "json";
    match (args.handoff, json) {
        (false, true) => print_json(&view)?,
        (false, false) => print!("{}", experience::render_text(&view)),
        (true, true) => print!(
            "{}",
            experience::format_handoff_json(&experience::handoff(&view))?
        ),
        (true, false) => print!(
            "{}",
            experience::render_handoff_text_for_view(&view, &experience::handoff(&view))
        ),
    }
    Ok(0)
}

fn handle_pending(args: PendingArgs) -> Result<u8> {
    // Every error from a pending subcommand carries the SIMULATED label.
    handle_pending_inner(args).map_err(|err| match err {
        TaintLockError::Pending(_) => err,
        other => TaintLockError::Pending(other.to_string()),
    })
}

fn handle_pending_inner(args: PendingArgs) -> Result<u8> {
    let clock = SystemClock;
    let tmp_root = env::temp_dir();
    let mutating = matches!(
        args.action,
        PendingSubcommand::Approve { .. }
            | PendingSubcommand::Refuse { .. }
            | PendingSubcommand::Cancel { .. }
            | PendingSubcommand::Resume { .. }
    );
    if mutating {
        refuse_inside_session(|name| env::var_os(name))?;
    }
    fn operator<'a>(
        clock: &'a SystemClock,
        tmp_root: &'a Path,
        sink: Option<&'a PathBuf>,
    ) -> Operator<'a> {
        let op = Operator::new(clock).with_tmp_root(tmp_root);
        match sink {
            Some(path) => op.with_sink(path.as_path()),
            None => op,
        }
    }
    match args.action {
        PendingSubcommand::Review {
            pending_store,
            id,
            session,
            window_minutes,
            workspace,
            audit,
            format,
            ..
        } => {
            let store = PendingStore::open(&pending_store)?;
            let review = pending_flow::review::read(
                &store,
                id.as_deref(),
                session.as_deref(),
                window_minutes,
                workspace.as_deref(),
                audit.as_deref(),
                &operator(&clock, &tmp_root, None),
            )?;
            if format == "json" {
                print_json(&review)?;
            } else {
                pending_flow::review::print_text(&review);
            }
            Ok(0)
        }
        PendingSubcommand::List {
            pending_dir,
            mock_sink_dir,
            json,
        } => {
            let store = PendingStore::open(&pending_dir)?;
            let op = operator(&clock, &tmp_root, mock_sink_dir.as_ref());
            let mut items = Vec::new();
            for id in store.list_ids()? {
                items.push(pending_flow::inspect(&store, &id, &op)?);
            }
            if json {
                let rows: Vec<serde_json::Value> = items.iter().map(|i| i.to_json()).collect();
                print_json(&serde_json::json!({
                    "simulated": true,
                    "label": SIMULATED,
                    "label_detail": SIMULATED_LABEL,
                    "count": rows.len(),
                    "records": rows
                }))?;
            } else {
                println!(
                    "SIMULATED / MOCK PENDING ACTIONS: {} record(s); destination {} only",
                    items.len(),
                    MOCK_SINK_KIND
                );
                for item in &items {
                    println!("{}", item.summary_line());
                }
            }
            Ok(0)
        }
        PendingSubcommand::Show {
            id,
            pending_dir,
            mock_sink_dir,
            json,
        } => {
            let store = PendingStore::open(&pending_dir)?;
            let item = pending_flow::inspect(
                &store,
                &id,
                &operator(&clock, &tmp_root, mock_sink_dir.as_ref()),
            )?;
            if json {
                print_json(&item.to_json())?;
            } else {
                print!(
                    "{}",
                    item.render_text(pending_flow::Clock::now_unix_ms(&clock))
                );
            }
            Ok(0)
        }
        PendingSubcommand::Approve {
            id,
            pending_dir,
            proposal_sha256,
            mock_sink_dir,
        } => {
            let store = PendingStore::open(&pending_dir)?;
            let outcome = pending_flow::approve(
                &store,
                &id,
                &proposal_sha256,
                &operator(&clock, &tmp_root, Some(&mock_sink_dir)),
            )?;
            Ok(print_outcome(&outcome))
        }
        PendingSubcommand::Refuse {
            id,
            pending_dir,
            mock_sink_dir,
        } => {
            let store = PendingStore::open(&pending_dir)?;
            let op = operator(&clock, &tmp_root, mock_sink_dir.as_ref());
            Ok(print_outcome(&pending_flow::refuse(&store, &id, &op)?))
        }
        PendingSubcommand::Cancel {
            id,
            pending_dir,
            mock_sink_dir,
        } => {
            let store = PendingStore::open(&pending_dir)?;
            let op = operator(&clock, &tmp_root, mock_sink_dir.as_ref());
            Ok(print_outcome(&pending_flow::cancel(&store, &id, &op)?))
        }
        PendingSubcommand::Resume {
            id,
            pending_dir,
            mock_sink_dir,
        } => {
            let store = PendingStore::open(&pending_dir)?;
            let op = operator(&clock, &tmp_root, Some(&mock_sink_dir));
            Ok(print_outcome(&pending_flow::resume(&store, &id, &op)?))
        }
        PendingSubcommand::SinkList {
            mock_sink_dir,
            json,
        } => {
            let lines = pending_flow::read_ledger(&mock_sink_dir)?;
            if json {
                let values: Vec<&serde_json::Value> = lines.iter().map(|l| &l.value).collect();
                print_json(&serde_json::json!({
                    "simulated": true,
                    "label": SIMULATED,
                    "sink": MOCK_SINK_KIND,
                    "ledger_file": LEDGER_FILE,
                    "count": values.len(),
                    "lines": values
                }))?;
            } else {
                println!(
                    "SIMULATED MOCK LOCAL SINK LEDGER ({}): {} line(s); nothing was sent anywhere",
                    MOCK_SINK_KIND,
                    lines.len()
                );
                for line in &lines {
                    println!("{}", pending_flow::render_ledger_line(&line.value));
                }
            }
            Ok(0)
        }
    }
}

#[cfg(test)]
mod vault_cli_tests {
    use super::*;
    use clap::CommandFactory;

    fn run_args(config: &Path) -> RunArgs {
        let config = config.to_str().unwrap();
        let argv = [
            "taintlock",
            "run",
            "--config",
            config,
            "--vault",
            "--",
            "true",
        ];
        let Commands::Run(args) = Cli::try_parse_from(argv).unwrap().command else {
            panic!("expected a run command");
        };
        args
    }

    #[test]
    fn the_help_of_run_and_wrap_says_that_a_session_taints_itself() {
        for name in ["run", "wrap"] {
            let mut cli = Cli::command();
            let command = cli.find_subcommand_mut(name).unwrap();
            for help in [command.render_help(), command.render_long_help()] {
                let help = help.to_string();
                let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
                for part in [
                    "A session taints itself: a GET to a host outside taint.trusted_read_hosts \
                     counts as an untrusted read",
                    "the second request of a `git clone` or a second `gh` call is refused under \
                     `deny` and asked about under `prompt`",
                ] {
                    assert!(help.contains(part), "{name}: {part} is not in {help}");
                }
            }
        }
    }

    #[test]
    fn e12_a_policy_that_changed_between_the_halves_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.yaml");
        fs::write(&path, Config::starter_yaml(AuthMode::ApiKey)).unwrap();
        let (_, before) = load_policy(&path).unwrap();
        fs::write(
            &path,
            Config::starter_yaml(AuthMode::ApiKey) + "# changed\n",
        )
        .unwrap();
        let handoff = Handoff {
            policy_sha256: before,
            binding_sha256: String::new(),
            env: Default::default(),
        };
        let error = handle_run(run_args(&path), Stage::Sealed(handoff)).unwrap_err();
        assert!(error.to_string().contains("the policy changed"), "{error}");
    }

    #[test]
    fn the_second_half_starts_sessions_only() {
        let argv = [
            "taintlock",
            EXEC_SUBCOMMAND,
            "--handoff-fd",
            "3",
            "--",
            "run",
            "--",
            "sh",
        ];
        let Commands::VaultExec(args) = Cli::try_parse_from(argv).unwrap().command else {
            panic!("expected the hidden command");
        };
        assert_eq!(args.handoff_fd, 3);
        assert_eq!(args.arguments, ["run", "--", "sh"]);
    }
}

#[cfg(test)]
mod pending_cli_tests {
    use super::*;

    fn parse(args: &[&str]) -> PendingSubcommand {
        let argv = ["taintlock", "pending"]
            .into_iter()
            .chain(args.iter().copied());
        let Commands::Pending(args) = Cli::try_parse_from(argv).unwrap().command else {
            panic!("expected pending command");
        };
        args.action
    }

    #[test]
    fn pending_directory_aliases_select_the_same_store() {
        for flag in ["--pending-dir", "--pending-store"] {
            for command in ["list", "show", "approve", "refuse", "cancel", "resume"] {
                let mut args = vec![command, flag, "records"];
                if command != "list" {
                    args.push("pend_example");
                }
                if matches!(command, "approve" | "resume") {
                    args.extend(["--mock-sink-dir", "sink"]);
                }
                if command == "approve" {
                    args.extend(["--proposal-sha256", "example"]);
                }
                let path = match parse(&args) {
                    PendingSubcommand::List { pending_dir, .. }
                    | PendingSubcommand::Show { pending_dir, .. }
                    | PendingSubcommand::Approve { pending_dir, .. }
                    | PendingSubcommand::Refuse { pending_dir, .. }
                    | PendingSubcommand::Cancel { pending_dir, .. }
                    | PendingSubcommand::Resume { pending_dir, .. } => pending_dir,
                    other => panic!("unexpected command {other:?}"),
                };
                assert_eq!(path, Path::new("records"));
            }
        }
    }

    #[test]
    fn review_aliases_preserve_store_and_output_format() {
        for flag in ["--pending-dir", "--pending-store"] {
            for (options, expected) in [
                (&[][..], "text"),
                (&["--json"][..], "json"),
                (&["--format", "json"][..], "json"),
            ] {
                let mut args = vec!["review", flag, "records"];
                args.extend_from_slice(options);
                let PendingSubcommand::Review {
                    pending_store,
                    format,
                    ..
                } = parse(&args)
                else {
                    panic!("expected review");
                };
                assert_eq!(pending_store, Path::new("records"));
                assert_eq!(format, expected);
            }
        }
    }
}
