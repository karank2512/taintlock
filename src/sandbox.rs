use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::{AuthMode, Config, SecretSource};
use crate::error::{Result, TaintLockError};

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

        let mut deny_read = Vec::new();
        for entry in &cfg.sandbox.deny_read {
            let expanded = expand_path(entry, &workspace, &home_canon);
            let resolved = resolve_canonical_path(&expanded);
            if !deny_read.contains(&resolved) {
                deny_read.push(resolved);
            }
        }
        // Vaulted .env files must never be readable by the confined child.
        for secret in &cfg.secrets {
            if let SecretSource::EnvFile { path, .. } = &secret.source {
                let expanded = expand_path(path, base_dir, &home_canon);
                let resolved = resolve_canonical_path(&expanded);
                if !deny_read.contains(&resolved) {
                    deny_read.push(resolved);
                }
            }
        }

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
        })
    }
}

/// Generate a macOS Seatbelt (SBPL v1) profile enforcing:
/// * Outbound network denied except `localhost:<proxy_port>` and the supervisor IPC Unix socket.
/// * File writes denied outside `$WORKSPACE`, `$TMPDIR`, and standard TTY/null devices.
/// * Explicit credential read denials (`~/.ssh`, `~/.aws`, vaulted `.env`, etc.) and
///   persistence write denials (`.git/hooks`, shell profiles, `LaunchAgents`) placed last
///   so Seatbelt's last-match-wins precedence always denies them.
pub fn generate_seatbelt_profile(spec: &SandboxSpec) -> String {
    let mut sb = String::new();
    sb.push_str("(version 1)\n");
    sb.push_str("(allow default)\n");

    // Network confinement: force all egress through the local proxy + supervisor UDS.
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

        let mut args = Vec::with_capacity(cmd.len() + 4);
        args.push("__landlock-exec".to_string());
        args.push("--spec".to_string());
        args.push(spec_path.to_string_lossy().into_owned());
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

/// Apply Linux Landlock filesystem (ABI v1+) and TCP port (ABI v4, Linux 6.7+) rules to the
/// current process, then `exec` the target command in 100% safe Rust.
#[cfg(target_os = "linux")]
pub fn apply_landlock_and_exec(spec_path: &Path, cmd: &[String]) -> Result<()> {
    use std::os::unix::process::CommandExt;

    use landlock::{
        Access, AccessFs, AccessNet, NetPort, PathBeneath, PathFd, Ruleset, RulesetAttr,
        RulesetCreatedAttr, RulesetStatus, ABI,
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

    // Read-only system roots (intentionally excluding /home and /root).
    for sys_dir in [
        "/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/proc", "/sys", "/dev", "/opt", "/run",
    ] {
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
                ruleset = ruleset
                    .add_rule(PathBeneath::new(fd, rw_access))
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
            .add_rule(PathBeneath::new(fd, read_access))
            .map_err(|err| TaintLockError::Sandbox(format!("landlock CA rule failed: {}", err)))?;
    }

    // Allow read/execute of the taintlock binary itself so session PATH shims and mcp-proxy
    // can invoke `taintlock __shim` / `taintlock mcp-proxy` inside Landlock confinement.
    if let Ok(self_exe) = std::env::current_exe() {
        if let Ok(fd) = PathFd::new(&self_exe) {
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, read_access))
                .map_err(|err| {
                    TaintLockError::Sandbox(format!("landlock self_exe rule failed: {}", err))
                })?;
        }
    }

    // Narrow OAuth compatibility read paths (only populated in oauth-compat mode).
    for oauth_path in &spec.allow_oauth_paths {
        if oauth_path.exists() {
            if let Ok(fd) = PathFd::new(oauth_path) {
                ruleset = ruleset
                    .add_rule(PathBeneath::new(fd, read_access))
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

    // Read/write access strictly for $WORKSPACE and ephemeral $TMPDIR (which also hosts IPC UDS).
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

    // Landlock ABI v4 TCP connect allowlist: local supervisor proxy port only.
    ruleset = ruleset
        .add_rule(NetPort::new(spec.proxy_port, AccessNet::ConnectTcp))
        .map_err(|err| {
            TaintLockError::Sandbox(format!("landlock TCP port rule failed: {}", err))
        })?;

    let status = ruleset.restrict_self().map_err(|err| {
        TaintLockError::Sandbox(format!("landlock restrict_self failed: {}", err))
    })?;

    match status.ruleset {
        RulesetStatus::FullyEnforced => {}
        RulesetStatus::PartiallyEnforced => {
            eprintln!(
                "taintlock warning: Linux kernel < 6.7 detected; Landlock filesystem confinement is active, while raw TCP socket blocking requires Linux 6.7+ (Landlock ABI v4) or a network namespace"
            );
        }
        RulesetStatus::NotEnforced => {
            return Err(TaintLockError::Sandbox(
                "Landlock LSM is not supported or not enabled on this Linux kernel; failing closed"
                    .to_string(),
            ));
        }
    }

    let err = std::process::Command::new(&cmd[0]).args(&cmd[1..]).exec();
    Err(TaintLockError::Sandbox(format!(
        "failed to exec '{}' inside Landlock sandbox: {}",
        cmd[0], err
    )))
}

#[cfg(not(target_os = "linux"))]
pub fn apply_landlock_and_exec(_spec_path: &Path, _cmd: &[String]) -> Result<()> {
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

fn expand_path(raw: &str, relative_base: &Path, home_dir: &Path) -> PathBuf {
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
pub fn resolve_canonical_path(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }

    let mut pending_suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = path.to_path_buf();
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

fn normalize_lexical(path: &Path) -> PathBuf {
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

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|err| TaintLockError::io(path, err))?;
    file.write_all(bytes)
        .map_err(|err| TaintLockError::io(path, err))?;
    file.flush().map_err(|err| TaintLockError::io(path, err))?;
    Ok(())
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
