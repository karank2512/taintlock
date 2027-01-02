use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::claude_config::SESSION_STATE;
use crate::config::{AuthMode, Config, SecretSource};
use crate::error::{Result, TaintLockError};

/// The system directories that Landlock lets every command read and execute, with all below them.
/// `/home` and `/root` are left out on purpose.
pub(crate) const LINUX_SYSTEM_READ_ROOTS: [&str; 11] = [
    "/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/proc", "/sys", "/dev", "/opt", "/run",
];

/// Resolved OS-confinement specification passed to macOS Seatbelt or Linux Landlock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxSpec {
    pub workspace: PathBuf,
    pub tmpdir: PathBuf,
    pub home_dir: PathBuf,
    pub proxy_port: u16,
    pub ipc_sock_path: PathBuf,
    pub ca_pem_path: PathBuf,
    pub deny_read: Vec<PathBuf>,
    pub deny_write: Vec<PathBuf>,
    pub allow_oauth_paths: Vec<PathBuf>,
    /// Refuse to start the command unless the kernel enforces every requested right.
    #[serde(default)]
    pub strict: bool,
    /// Single files outside the usual roots that the command may read and execute.
    #[serde(default)]
    pub extra_read_files: Vec<PathBuf>,
    /// The session's own Claude Code configuration, if it has one: readable, and writable only
    /// below `session-env`. Nothing in it can be executed by path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claude_config_dir: Option<PathBuf>,
}

/// Concrete OS-level command wrapper ready to spawn under kernel confinement.
#[derive(Debug, Clone)]
pub struct PreparedSandboxCommand {
    pub program: String,
    pub args: Vec<String>,
}

impl SandboxSpec {
    /// Build a canonicalized `SandboxSpec` from a validated `Config` and runtime paths.
    /// Automatically adds all vaulted `env_file` secret paths to `deny_read`.
    #[allow(clippy::too_many_arguments)]
    pub fn from_config(
        cfg: &Config,
        base_dir: &Path,
        home_dir: &Path,
        tmpdir: &Path,
        proxy_port: u16,
        ipc_sock_path: &Path,
        ca_pem_path: &Path,
    ) -> Result<Self> {
        let home_canon = resolve_canonical_path(home_dir);
        let workspace = checked_workspace(cfg, base_dir, &home_canon)?;
        let tmpdir_canon = resolve_canonical_path(tmpdir);
        let ipc_canon = resolve_canonical_path(ipc_sock_path);
        let ca_canon = resolve_canonical_path(ca_pem_path);

        // Seatbelt uses this deny list. Landlock grants the whole workspace.
        let deny_read = resolved_deny_read(cfg, &workspace, base_dir, &home_canon);

        let mut deny_write = Vec::new();
        for entry in &cfg.sandbox.deny_write {
            let expanded = expand_path(entry, &workspace, &home_canon);
            let resolved = resolve_canonical_path(&expanded);
            if !deny_write.contains(&resolved) {
                deny_write.push(resolved);
            }
        }

        let mut allow_oauth_paths = Vec::new();
        if cfg.profile.auth_mode == AuthMode::OauthCompat {
            for entry in &cfg.sandbox.allow_oauth_paths {
                let expanded = expand_path(entry, &workspace, &home_canon);
                let resolved = resolve_canonical_path(&expanded);
                if !allow_oauth_paths.contains(&resolved) {
                    allow_oauth_paths.push(resolved);
                }
            }
        }

        Ok(Self {
            workspace,
            tmpdir: tmpdir_canon,
            home_dir: home_canon,
            proxy_port,
            ipc_sock_path: ipc_canon,
            ca_pem_path: ca_canon,
            deny_read,
            deny_write,
            allow_oauth_paths,
            strict: false,
            extra_read_files: Vec::new(),
            claude_config_dir: None,
        })
    }
}

/// Configured read denials plus every dotenv path the policy names, canonicalized.
pub(crate) fn resolved_deny_read(
    cfg: &Config,
    workspace: &Path,
    base_dir: &Path,
    home: &Path,
) -> Vec<PathBuf> {
    let configured = cfg
        .sandbox
        .deny_read
        .iter()
        .map(|entry| expand_path(entry, workspace, home));
    let vaulted = cfg.secrets.iter().filter_map(|s| match &s.source {
        SecretSource::EnvFile { path, .. } => Some(expand_path(path, base_dir, home)),
        SecretSource::Keychain { .. } | SecretSource::Env { .. } => None,
    });
    let captured = cfg.vault.iter().flat_map(|vault| &vault.env_files);
    let captured = captured.map(|path| expand_path(path, base_dir, home));
    let mut out = Vec::new();
    for path in configured.chain(vaulted).chain(captured) {
        let resolved = resolve_canonical_path(&path);
        if !out.contains(&resolved) {
            out.push(resolved);
        }
    }
    out
}

/// File in the private session directory where the Landlock launcher leaves a warning for the
/// supervisor. The launcher's own stderr is the child's PTY, which becomes the child's output.
const LANDLOCK_WARNING_FILE: &str = "landlock-warning.txt";

/// Take the launcher's warning, if it left one. The confined child cannot write this file: it
/// is outside the paths Landlock grants.
pub(crate) fn take_launcher_warning(session_dir: &Path) -> Option<String> {
    let path = session_dir.join(LANDLOCK_WARNING_FILE);
    let text = fs::read_to_string(&path).ok()?;
    let _ = fs::remove_file(&path);
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_string())
}

/// Describe what a partially enforced ruleset is missing, from the Landlock ABI the kernel
/// reported. TCP rules arrived with ABI v4 in Linux 6.7, so only an older ABI may be blamed on
/// the kernel version.
fn partial_enforcement_warning(abi: i32) -> String {
    if abi < 4 {
        format!(
            "taintlock warning: Linux kernel < 6.7 detected (Landlock ABI v{abi}); Landlock filesystem confinement is active, while raw TCP socket blocking requires Linux 6.7+ (Landlock ABI v4) or a network namespace"
        )
    } else {
        format!(
            "taintlock warning: Landlock ABI v{abi} supports filesystem and TCP rules, but not every requested right was enforced; treat confinement as partial"
        )
    }
}

/// What the kernel reported after a Landlock ruleset was applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandlockEnforcement {
    Full,
    /// Some requested rights are missing. The value is the Landlock ABI of the kernel.
    Partial(i32),
    Absent,
}

impl LandlockEnforcement {
    /// Whether the command may start, with a warning to show if confinement is partial. Strict
    /// mode accepts full enforcement only.
    pub fn admit(self, strict: bool) -> Result<Option<String>> {
        match self {
            Self::Full => Ok(None),
            Self::Partial(abi) if strict => Err(TaintLockError::Sandbox(format!(
                "strict sandbox: Landlock enforcement is partial (ABI v{abi}); the command was not started"
            ))),
            Self::Partial(abi) => Ok(Some(partial_enforcement_warning(abi))),
            Self::Absent => Err(TaintLockError::Sandbox(
                "Landlock LSM is not supported or not enabled on this Linux kernel; failing closed"
                    .to_string(),
            )),
        }
    }
}

/// Generate macOS Seatbelt rules for outbound connections and file access.
/// Allow the local proxy and IPC socket for outbound connections. Emit write
/// allows for the workspace, temporary directory and selected devices, then
/// apply configured write denials and credential read/write denials.
pub fn generate_seatbelt_profile(spec: &SandboxSpec) -> String {
    let mut sb = String::new();
    sb.push_str("(version 1)\n");
    sb.push_str("(allow default)\n");

    // Allow outbound connections to the proxy endpoint and supervisor socket.
    sb.push_str("(deny network-outbound)\n");
    sb.push_str(&format!(
        "(allow network-outbound (remote ip \"localhost:{}\"))\n",
        spec.proxy_port
    ));
    sb.push_str(&format!(
        "(allow network-outbound (remote unix-socket (path-literal \"{}\")))\n",
        escape_sbpl(&spec.ipc_sock_path.to_string_lossy())
    ));

    // Filesystem write confinement: workspace, ephemeral tmpdir, and PTY/null devices only.
    sb.push_str("(deny file-write*)\n");
    sb.push_str(&format!(
        "(allow file-write* (subpath \"{}\"))\n",
        escape_sbpl(&spec.workspace.to_string_lossy())
    ));
    sb.push_str(&format!(
        "(allow file-write* (subpath \"{}\"))\n",
        escape_sbpl(&spec.tmpdir.to_string_lossy())
    ));
    sb.push_str(
        "(allow file-write* (literal \"/dev/null\") (literal \"/dev/tty\") (regex #\"^/dev/ttys[0-9]+$\"))\n",
    );

    // Reads are allowed everywhere, so only the writes of the client's session state need a rule.
    if let Some(config) = &spec.claude_config_dir {
        let state = escape_sbpl(&config.join(SESSION_STATE).to_string_lossy());
        sb.push_str(&format!("(allow file-write* (subpath \"{state}\"))\n"));
        sb.push_str(&format!("(deny process-exec* (subpath \"{state}\"))\n"));
    }

    // Last-match-wins explicit persistence write denials (e.g. .git/hooks inside workspace).
    for path in &spec.deny_write {
        let escaped = escape_sbpl(&path.to_string_lossy());
        sb.push_str(&format!(
            "(deny file-write* (literal \"{}\") (subpath \"{}\"))\n",
            escaped, escaped
        ));
    }

    // Last-match-wins explicit credential read and write denials (~/.ssh, ~/.aws, .env, etc.).
    for path in &spec.deny_read {
        let escaped = escape_sbpl(&path.to_string_lossy());
        sb.push_str(&format!(
            "(deny file-read* (literal \"{}\") (subpath \"{}\"))\n",
            escaped, escaped
        ));
        sb.push_str(&format!(
            "(deny file-write* (literal \"{}\") (subpath \"{}\"))\n",
            escaped, escaped
        ));
    }

    sb
}

/// Prepare a platform-confined command wrapping `cmd` via macOS `sandbox-exec` or
/// Linux Landlock self-confinement (`__landlock-exec`).
pub fn prepare_sandboxed_command(
    spec: &SandboxSpec,
    session_dir: &Path,
    cmd: &[String],
    taintlock_bin: Option<&Path>,
) -> Result<PreparedSandboxCommand> {
    if cmd.is_empty() {
        return Err(TaintLockError::Sandbox(
            "cannot run empty command inside sandbox".to_string(),
        ));
    }

    #[cfg(target_os = "macos")]
    {
        let _ = taintlock_bin;
        let profile = generate_seatbelt_profile(spec);
        let profile_path = session_dir.join("seatbelt.sb");
        write_private_file(&profile_path, profile.as_bytes())?;

        let mut args = Vec::with_capacity(cmd.len() + 3);
        args.push("-f".to_string());
        args.push(profile_path.to_string_lossy().into_owned());
        args.push("--".to_string());
        args.extend(cmd.iter().cloned());

        Ok(PreparedSandboxCommand {
            program: "/usr/bin/sandbox-exec".to_string(),
            args,
        })
    }

    #[cfg(target_os = "linux")]
    {
        let spec_path = session_dir.join("landlock-spec.json");
        let serialized = serde_json::to_vec(spec)
            .map_err(|err| TaintLockError::Sandbox(format!("failed to serialize spec: {}", err)))?;
        write_private_file(&spec_path, &serialized)?;

        let self_exe = match taintlock_bin {
            Some(p) => p.to_path_buf(),
            None => std::env::current_exe().map_err(|err| {
                TaintLockError::Sandbox(format!("failed to locate taintlock binary: {}", err))
            })?,
        };

        let mut args = Vec::with_capacity(cmd.len() + 6);
        args.push("__landlock-exec".to_string());
        args.push("--spec".to_string());
        args.push(spec_path.to_string_lossy().into_owned());
        let warning_path = session_dir.join(LANDLOCK_WARNING_FILE);
        args.push("--warning-file".to_string());
        args.push(warning_path.to_string_lossy().into_owned());
        args.push("--".to_string());
        args.extend(cmd.iter().cloned());

        Ok(PreparedSandboxCommand {
            program: self_exe.to_string_lossy().into_owned(),
            args,
        })
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (spec, session_dir);
        Err(TaintLockError::Sandbox(
            "OS kernel confinement is supported on macOS (Seatbelt) and Linux (Landlock) only"
                .to_string(),
        ))
    }
}

/// Request Landlock ABI v4 filesystem and network rights, then exec the command
/// after full or partial enforcement. Reject an unenforced ruleset. A partial enforcement
/// warning goes to `warning_path` when the supervisor supplies one, otherwise to stderr.
#[cfg(target_os = "linux")]
pub fn apply_landlock_and_exec(
    spec_path: &Path,
    cmd: &[String],
    warning_path: Option<&Path>,
) -> Result<()> {
    use std::os::unix::process::CommandExt;

    use landlock::{
        Access, AccessFs, AccessNet, LandlockStatus, NetPort, PathBeneath, PathFd, Ruleset,
        RulesetAttr, RulesetCreatedAttr, RulesetStatus, ABI,
    };

    if cmd.is_empty() {
        return Err(TaintLockError::Sandbox(
            "landlock-exec requires a non-empty command".to_string(),
        ));
    }

    let raw = fs::read_to_string(spec_path).map_err(|err| TaintLockError::io(spec_path, err))?;
    let spec: SandboxSpec = serde_json::from_str(&raw)
        .map_err(|err| TaintLockError::Sandbox(format!("invalid landlock spec JSON: {}", err)))?;

    let abi = ABI::V4;
    let mut ruleset = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))
        .map_err(|err| TaintLockError::Sandbox(format!("landlock fs handle failed: {}", err)))?
        .handle_access(AccessNet::from_all(abi))
        .map_err(|err| TaintLockError::Sandbox(format!("landlock net handle failed: {}", err)))?
        .create()
        .map_err(|err| {
            TaintLockError::Sandbox(format!("landlock ruleset create failed: {}", err))
        })?;

    let read_access = AccessFs::from_read(abi);
    let rw_access = AccessFs::from_all(abi);
    // Directory-only rights do not apply to a file. Requesting them anyway makes the library
    // report partial enforcement on every kernel, hiding whether anything is really missing.
    let file_access = AccessFs::from_file(abi);
    // Open before restricting: the session directory is not writable afterwards.
    let mut warning_out: Box<dyn Write> = match warning_path {
        Some(path) => Box::new(open_private_file(path)?),
        None => Box::new(std::io::stderr()),
    };

    for sys_dir in LINUX_SYSTEM_READ_ROOTS {
        let p = Path::new(sys_dir);
        if p.exists() {
            if let Ok(fd) = PathFd::new(p) {
                ruleset = ruleset
                    .add_rule(PathBeneath::new(fd, read_access))
                    .map_err(|err| {
                        TaintLockError::Sandbox(format!(
                            "landlock add read rule for {} failed: {}",
                            sys_dir, err
                        ))
                    })?;
            }
        }
    }

    // Standard character devices and PTY slave nodes need write access.
    for dev_path in ["/dev/null", "/dev/tty", "/dev/pts"] {
        let p = Path::new(dev_path);
        if p.exists() {
            if let Ok(fd) = PathFd::new(p) {
                let access = if p.is_dir() { rw_access } else { file_access };
                ruleset = ruleset
                    .add_rule(PathBeneath::new(fd, access))
                    .map_err(|err| {
                        TaintLockError::Sandbox(format!(
                            "landlock add device rule for {} failed: {}",
                            dev_path, err
                        ))
                    })?;
            }
        }
    }

    // Ephemeral session CA file (read-only).
    if spec.ca_pem_path.exists() {
        let fd = PathFd::new(&spec.ca_pem_path).map_err(|err| {
            TaintLockError::Sandbox(format!("landlock CA path open failed: {}", err))
        })?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, read_access & file_access))
            .map_err(|err| TaintLockError::Sandbox(format!("landlock CA rule failed: {}", err)))?;
    }

    // Allow read/execute of the taintlock binary itself so session PATH shims and mcp-proxy
    // can invoke `taintlock __shim` / `taintlock mcp-proxy` inside Landlock confinement.
    if let Ok(self_exe) = std::env::current_exe() {
        if let Ok(fd) = PathFd::new(&self_exe) {
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, read_access & file_access))
                .map_err(|err| {
                    TaintLockError::Sandbox(format!("landlock self_exe rule failed: {}", err))
                })?;
        }
    }

    for path in &spec.extra_read_files {
        let fd = PathFd::new(path).map_err(|err| {
            TaintLockError::Sandbox(format!("landlock read file open failed: {}", err))
        })?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, read_access & file_access))
            .map_err(|err| {
                TaintLockError::Sandbox(format!("landlock read file rule failed: {}", err))
            })?;
    }

    // The session's own client configuration. No right to execute, and in the writable part no links,
    // sockets, pipes or devices.
    if let Some(config) = &spec.claude_config_dir {
        let read = AccessFs::ReadFile | AccessFs::ReadDir;
        let write = AccessFs::WriteFile
            | AccessFs::Truncate
            | AccessFs::MakeReg
            | AccessFs::MakeDir
            | AccessFs::RemoveFile
            | AccessFs::RemoveDir;
        for (dir, access) in [
            (config.clone(), read),
            (config.join(SESSION_STATE), read | write),
        ] {
            let failed = |err: &dyn std::fmt::Display| {
                TaintLockError::Sandbox(format!("landlock client configuration rule failed: {err}"))
            };
            let fd = PathFd::new(&dir).map_err(|err| failed(&err))?;
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, access))
                .map_err(|err| failed(&err))?;
        }
    }

    // Request read access to configured paths in oauth-compat mode.
    for oauth_path in &spec.allow_oauth_paths {
        if oauth_path.exists() {
            if let Ok(fd) = PathFd::new(oauth_path) {
                let access = if oauth_path.is_dir() {
                    read_access
                } else {
                    read_access & file_access
                };
                ruleset = ruleset
                    .add_rule(PathBeneath::new(fd, access))
                    .map_err(|err| {
                        TaintLockError::Sandbox(format!(
                            "landlock oauth read rule failed for {}: {}",
                            oauth_path.display(),
                            err
                        ))
                    })?;
            }
        }
    }

    // Grant workspace and session tmpdir access without per-path deny exceptions.
    // Selected devices receive separate write grants above.
    for rw_dir in [&spec.workspace, &spec.tmpdir] {
        let fd = PathFd::new(rw_dir).map_err(|err| {
            TaintLockError::Sandbox(format!(
                "landlock open rw dir {} failed: {}",
                rw_dir.display(),
                err
            ))
        })?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, rw_access))
            .map_err(|err| {
                TaintLockError::Sandbox(format!(
                    "landlock rw rule for {} failed: {}",
                    rw_dir.display(),
                    err
                ))
            })?;
    }

    // Request TCP connect access by proxy port number, without an address filter.
    ruleset = ruleset
        .add_rule(NetPort::new(spec.proxy_port, AccessNet::ConnectTcp))
        .map_err(|err| {
            TaintLockError::Sandbox(format!("landlock TCP port rule failed: {}", err))
        })?;

    let status = ruleset.restrict_self().map_err(|err| {
        TaintLockError::Sandbox(format!("landlock restrict_self failed: {}", err))
    })?;

    let enforcement = match status.ruleset {
        RulesetStatus::FullyEnforced => LandlockEnforcement::Full,
        RulesetStatus::PartiallyEnforced => LandlockEnforcement::Partial(match status.landlock {
            LandlockStatus::Available {
                effective_abi,
                kernel_abi,
            } => kernel_abi.unwrap_or(effective_abi as i32),
            _ => 0,
        }),
        RulesetStatus::NotEnforced => LandlockEnforcement::Absent,
    };
    if let Some(warning) = enforcement.admit(spec.strict)? {
        writeln!(warning_out, "{warning}").map_err(TaintLockError::io_no_path)?;
    }

    let err = std::process::Command::new(&cmd[0]).args(&cmd[1..]).exec();
    Err(TaintLockError::Sandbox(format!(
        "failed to exec '{}' inside Landlock sandbox: {}",
        cmd[0], err
    )))
}

#[cfg(not(target_os = "linux"))]
pub fn apply_landlock_and_exec(
    _spec_path: &Path,
    _cmd: &[String],
    _warning_path: Option<&Path>,
) -> Result<()> {
    Err(TaintLockError::Sandbox(
        "__landlock-exec is only supported on Linux".to_string(),
    ))
}

pub(crate) fn checked_workspace(cfg: &Config, base_dir: &Path, home_dir: &Path) -> Result<PathBuf> {
    let home = resolve_canonical_path(home_dir);
    let workspace = resolve_canonical_path(&expand_path(&cfg.sandbox.workspace, base_dir, &home));
    if workspace.parent().is_none() || workspace == home {
        return Err(TaintLockError::Sandbox(
            "resolved workspace is too broad; choose a separate project directory".to_string(),
        ));
    }
    Ok(workspace)
}

pub(crate) fn expand_path(raw: &str, relative_base: &Path, home_dir: &Path) -> PathBuf {
    if raw == "~" {
        home_dir.to_path_buf()
    } else if let Some(rest) = raw.strip_prefix("~/") {
        home_dir.join(rest)
    } else {
        let p = Path::new(raw);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            relative_base.join(p)
        }
    }
}

/// Resolve symlinks (such as macOS `/var` -> `/private/var`) for both existing paths and
/// not-yet-created descendants by canonicalizing the deepest existing ancestor.
/// A relative path is seen from the current directory, also when it does not exist yet.
pub fn resolve_canonical_path(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }

    let mut pending_suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    while !cur.exists() {
        if let Some(name) = cur.file_name() {
            pending_suffix.push(name.to_os_string());
        } else {
            break;
        }
        if !cur.pop() {
            break;
        }
    }

    let mut base = fs::canonicalize(&cur).unwrap_or(cur);
    for comp in pending_suffix.into_iter().rev() {
        base.push(comp);
    }

    normalize_lexical(&base)
}

pub(crate) fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn escape_sbpl(raw: &str) -> String {
    raw.replace('\\', "\\\\").replace('"', "\\\"")
}

fn open_private_file(path: &Path) -> Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).map_err(|err| TaintLockError::io(path, err))
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = open_private_file(path)?;
    file.write_all(bytes)
        .map_err(|err| TaintLockError::io(path, err))?;
    file.flush().map_err(|err| TaintLockError::io(path, err))?;
    Ok(())
}

#[cfg(test)]
mod landlock_warning_tests {
    use super::*;

    #[test]
    fn only_an_abi_without_tcp_rules_is_blamed_on_the_kernel_version() {
        for abi in [1, 2, 3] {
            let text = partial_enforcement_warning(abi);
            assert!(text.contains("Linux kernel < 6.7 detected"));
            assert!(text.contains(&format!("ABI v{abi}")));
        }
        for abi in [4, 5, 8] {
            let text = partial_enforcement_warning(abi);
            assert!(!text.contains("< 6.7"));
            assert!(text.contains(&format!("ABI v{abi}")));
        }
    }

    #[test]
    fn launcher_warning_is_taken_once_and_empty_means_none() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(take_launcher_warning(dir.path()), None);
        let path = dir.path().join(LANDLOCK_WARNING_FILE);
        write_private_file(&path, b"").unwrap();
        assert_eq!(take_launcher_warning(dir.path()), None);
        write_private_file(&path, b"fixture\n").unwrap();
        assert_eq!(
            take_launcher_warning(dir.path()).as_deref(),
            Some("fixture")
        );
        assert_eq!(take_launcher_warning(dir.path()), None);
    }
}

#[cfg(test)]
mod workspace_scope_tests {
    use super::*;
    use crate::config::AuthMode;

    #[test]
    fn accepts_separate_project_and_refuses_whole_home() {
        let folder = tempfile::tempdir().unwrap();
        let project = folder.path().join("project");
        std::fs::create_dir(&project).unwrap();
        let cfg = Config::from_yaml_str(&Config::starter_yaml(AuthMode::ApiKey)).unwrap();
        let result = checked_workspace(&cfg, &project, folder.path()).unwrap();
        assert_eq!(result, resolve_canonical_path(&project));
        let denied = checked_workspace(&cfg, folder.path(), folder.path()).unwrap_err();
        assert!(denied
            .to_string()
            .contains("resolved workspace is too broad"));
    }
}

#[cfg(test)]
mod claude_config_tests {
    use super::*;

    /// A session without its own client configuration keeps the rules and the stored form that every
    /// session had before there was one. Here that is checked as text, on any platform.
    #[test]
    fn only_a_session_with_its_own_configuration_gets_another_rule() {
        let cfg = Config::from_yaml_str(&Config::starter_yaml(AuthMode::ApiKey)).unwrap();
        let [base, home, tmp] = ["/fixture/ws", "/fixture/home", "/fixture/s/tmp"].map(Path::new);
        let [sock, ca] = ["/fixture/s/tmp/x.sock", "/fixture/s/ca.pem"].map(Path::new);
        let mut spec = SandboxSpec::from_config(&cfg, base, home, tmp, 1, sock, ca).unwrap();
        let plain = generate_seatbelt_profile(&spec);
        assert!(!plain.contains("claude-config") && !plain.contains("process-exec"));
        let stored = serde_json::to_string(&spec).unwrap();
        assert!(!stored.contains("claude_config_dir"), "{stored}");

        spec.claude_config_dir = Some("/fixture/s/claude-config".into());
        let own = generate_seatbelt_profile(&spec);
        let added: Vec<_> = own.lines().filter(|line| !plain.contains(line)).collect();
        let state = r#"(subpath "/fixture/s/claude-config/session-env")"#;
        let expected = [
            format!("(allow file-write* {state})"),
            format!("(deny process-exec* {state})"),
        ];
        assert_eq!(added, expected);
        assert_eq!(own.lines().count(), plain.lines().count() + 2);
    }
}
