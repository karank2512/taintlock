use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::audit::AuditSurface;
use crate::error::{Result, TaintLockError};
use crate::ipc::{IpcClient, IpcResponse, IPC_SOCK_ENV, IPC_TOKEN_ENV};
use crate::lockfile::sha256_hex;
use crate::taint::{SinkAction, SinkKind};

/// Environment variable storing the temporary session shim directory so shims can strip
/// themselves from PATH before locating the real system binary.
pub const SHIM_DIR_ENV: &str = "TAINTLOCK_SHIM_DIR";

/// Supported optional PATH-shimmed binaries queried against supervisor taint IPC.
pub const SHIMMED_TOOLS: &[&str] = &["git", "gh", "ssh"];

const SHIM_IPC_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShimClassification {
    Tier0Local,
    Tier1NetworkWrite,
}

/// Generate temporary `0700` PATH shim wrappers (`git`, `gh`, `ssh`) strictly inside `shim_dir`
/// (an ephemeral per-session directory, never modifying host PATH or user directories).
pub fn install_session_shims(shim_dir: &Path, taintlock_bin: &Path) -> Result<()> {
    fs::create_dir_all(shim_dir).map_err(|err| TaintLockError::io(shim_dir, err))?;
    let bin_escaped = single_quote_posix(&taintlock_bin.to_string_lossy());

    for &tool in SHIMMED_TOOLS {
        let shim_path = shim_dir.join(tool);
        let script = format!(
            "#!/bin/sh\nexec {} __shim {} -- \"$@\"\n",
            bin_escaped, tool
        );
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o700);
        }
        let mut f = opts
            .open(&shim_path)
            .map_err(|err| TaintLockError::io(&shim_path, err))?;
        f.write_all(script.as_bytes())
            .map_err(|err| TaintLockError::io(&shim_path, err))?;
        f.flush()
            .map_err(|err| TaintLockError::io(&shim_path, err))?;
    }
    Ok(())
}

/// Build a session-scoped PATH value with `shim_dir` prepended ahead of `existing_path`.
pub fn prepend_shim_dir_to_path(shim_dir: &Path, existing_path: Option<&str>) -> String {
    let dir_str = shim_dir.to_string_lossy();
    match existing_path {
        Some(p) if !p.is_empty() => format!("{}:{}", dir_str, p),
        _ => dir_str.into_owned(),
    }
}

/// Classify a `git`, `gh`, or `ssh` invocation into Tier 0 (local/read-only) vs
/// Tier 1 (`ShellNetworkWrite`, gated on `UNTRUSTED_READ`).
pub fn classify_shim_invocation(tool: &str, args: &[String]) -> ShimClassification {
    match tool {
        "git" => classify_git_args(args),
        "gh" => classify_gh_args(args),
        "ssh" => ShimClassification::Tier1NetworkWrite,
        _ => ShimClassification::Tier1NetworkWrite,
    }
}

fn classify_git_args(args: &[String]) -> ShimClassification {
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if matches!(
            arg,
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace"
        ) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        // First positional token is the git subcommand.
        return match arg {
            "push" | "send-email" => ShimClassification::Tier1NetworkWrite,
            "remote" => {
                let next = args.get(i + 1).map(String::as_str).unwrap_or("");
                if matches!(next, "set-url" | "add") {
                    ShimClassification::Tier1NetworkWrite
                } else {
                    ShimClassification::Tier0Local
                }
            }
            "status" | "diff" | "log" | "show" | "branch" | "rev-parse" | "ls-files" | "add"
            | "commit" | "init" | "config" | "checkout" | "switch" | "restore" | "stash"
            | "tag" | "merge" | "rebase" | "help" | "version" => ShimClassification::Tier0Local,
            _ => ShimClassification::Tier0Local,
        };
    }
    ShimClassification::Tier0Local
}

fn classify_gh_args(args: &[String]) -> ShimClassification {
    let first = args.first().map(String::as_str).unwrap_or("");
    let second = args.get(1).map(String::as_str).unwrap_or("");
    match (first, second) {
        ("--version" | "-v" | "version" | "status" | "help", _) => ShimClassification::Tier0Local,
        ("auth", "status") => ShimClassification::Tier0Local,
        ("repo" | "issue" | "pr", "view" | "list" | "diff" | "status" | "checks") => {
            ShimClassification::Tier0Local
        }
        ("api", _) => {
            let mut mutating = false;
            for (idx, a) in args.iter().enumerate() {
                if matches!(
                    a.as_str(),
                    "-f" | "-F" | "--field" | "--raw-field" | "--input"
                ) {
                    mutating = true;
                }
                if matches!(a.as_str(), "-X" | "--method") {
                    if let Some(m) = args.get(idx + 1) {
                        if !m.eq_ignore_ascii_case("GET") && !m.eq_ignore_ascii_case("HEAD") {
                            mutating = true;
                        }
                    }
                }
            }
            if mutating {
                ShimClassification::Tier1NetworkWrite
            } else {
                ShimClassification::Tier0Local
            }
        }
        // Fail closed for all other `gh` write commands (issue comment, pr create, release, etc.).
        _ => ShimClassification::Tier1NetworkWrite,
    }
}

/// Entrypoint for `taintlock __shim <tool> -- <args...>`:
/// enforces taint policy over supervisor UDS IPC for Tier 1 network-write commands,
/// then `exec`s the real binary from PATH (excluding `TAINTLOCK_SHIM_DIR`).
pub fn execute_shim(tool: &str, args: &[String]) -> Result<u8> {
    if !SHIMMED_TOOLS.contains(&tool) {
        return Err(TaintLockError::CliUsage(format!(
            "unsupported shim tool '{}'",
            tool
        )));
    }

    if classify_shim_invocation(tool, args) == ShimClassification::Tier1NetworkWrite {
        let sock = env::var(IPC_SOCK_ENV).map_err(|_| {
            TaintLockError::Ipc(format!(
                "taintlock shim: {} is unset; failing closed",
                IPC_SOCK_ENV
            ))
        })?;
        let token = env::var(IPC_TOKEN_ENV).map_err(|_| {
            TaintLockError::Ipc(format!(
                "taintlock shim: {} is unset; failing closed",
                IPC_TOKEN_ENV
            ))
        })?;

        let joined_args = args.join(" ");
        let action = SinkAction {
            surface: AuditSurface::Shell,
            kind: SinkKind::ShellNetworkWrite,
            target: tool.to_string(),
            method: args.first().cloned().unwrap_or_else(|| tool.to_string()),
            path: joined_args.clone(),
            summary: format!("{} {}", tool, joined_args).trim().to_string(),
            payload_sha256: Some(sha256_hex(joined_args.as_bytes())),
        };

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(TaintLockError::io_no_path)?;
        let client = IpcClient::new(sock, token);
        let check_res = rt.block_on(async {
            tokio::time::timeout(
                SHIM_IPC_TIMEOUT,
                client.check_shell_sink(action, args.to_vec()),
            )
            .await
        });

        let resp = match check_res {
            Ok(Ok(r)) => r,
            Ok(Err(err)) => {
                eprintln!(
                    "taintlock shim: supervisor IPC error (failing closed): {}",
                    err
                );
                return Ok(126);
            }
            Err(_) => {
                eprintln!("taintlock shim: supervisor IPC timed out (failing closed)");
                return Ok(126);
            }
        };

        let command_line = format!("{} {}", tool, joined_args);
        if let Some((code, message)) = shim_exit_for_response(command_line.trim(), &resp) {
            eprintln!("{}", message);
            return Ok(code);
        }
    }

    let shim_dir = env::var_os(SHIM_DIR_ENV).map(PathBuf::from);
    let real_bin = resolve_real_binary(tool, shim_dir.as_deref()).ok_or_else(|| {
        TaintLockError::Sandbox(format!(
            "taintlock shim: could not locate real '{}' binary on PATH",
            tool
        ))
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = Command::new(&real_bin).args(args).exec();
        Err(TaintLockError::Sandbox(format!(
            "taintlock shim: failed to exec '{}': {}",
            real_bin.display(),
            err
        )))
    }

    #[cfg(not(unix))]
    {
        let status = Command::new(&real_bin)
            .args(args)
            .status()
            .map_err(|err| TaintLockError::io(&real_bin, err))?;
        Ok(status.code().unwrap_or(1) as u8)
    }
}

/// Map a supervisor sink-check response to the shim's refusal, or `None` when allowed.
/// `202` with a well-formed pending id is `held` (exit 75, nothing executed, SIMULATED record);
/// every other non-allowed response keeps the unchanged `denied` exit 126 and text.
pub fn shim_exit_for_response(command_line: &str, resp: &IpcResponse) -> Option<(u8, String)> {
    if resp.status == 200 && resp.allowed == Some(true) {
        return None;
    }
    if resp.status == 202 && resp.allowed == Some(false) {
        if let Some(id) = resp
            .pending_id
            .as_deref()
            .filter(|id| crate::pending::is_valid_pending_id(id))
        {
            return Some((
                crate::pending::HELD_EXIT_CODE,
                format!(
                    "taintlock shim: HELD '{}' as pending approval {} (SIMULATED: approve records a decision only; resume appends one line to the bound local mock sink ledger; nothing is sent)",
                    command_line, id
                ),
            ));
        }
    }
    let reason = resp
        .reason
        .clone()
        .unwrap_or_else(|| "denied by session taint policy".to_string());
    Some((
        126,
        format!(
            "taintlock shim: blocked '{}' (ASI01): {}",
            command_line, reason
        ),
    ))
}

/// Find `tool` in `PATH` while skipping `skip_dir` (the temporary shim directory).
pub fn resolve_real_binary(tool: &str, skip_dir: Option<&Path>) -> Option<PathBuf> {
    let skip_canon =
        skip_dir.and_then(|d| fs::canonicalize(d).ok().or_else(|| Some(d.to_path_buf())));
    let path_var = env::var_os("PATH")?;

    for dir in env::split_paths(&path_var) {
        let dir_canon = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if let Some(ref skip) = skip_canon {
            if &dir_canon == skip {
                continue;
            }
        }
        let candidate = dir.join(tool);
        if candidate.is_file() && is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .map(|m| (m.permissions().mode() & 0o111) != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

pub(crate) fn single_quote_posix(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

#[cfg(test)]
mod shim_response_tests {
    use super::*;

    fn response(status: u16, allowed: bool, pending_id: Option<&str>) -> IpcResponse {
        IpcResponse {
            status,
            allowed: Some(allowed),
            action_sha256: None,
            reason: Some("fictional policy reason".to_string()),
            snapshot: None,
            pending_id: pending_id.map(str::to_string),
            ..IpcResponse::default()
        }
    }

    #[test]
    fn held_and_denied_responses_map_to_distinct_exits() {
        let line = "gh issue comment 42 --body fictional";
        assert_eq!(
            shim_exit_for_response(line, &response(200, true, None)),
            None
        );

        let id = format!("pend_{}", "a".repeat(32));
        let (code, text) = shim_exit_for_response(line, &response(202, false, Some(&id))).unwrap();
        assert_eq!(code, 75);
        assert!(text.contains("HELD") && text.contains("SIMULATED") && text.contains(&id));

        let (code, text) = shim_exit_for_response(line, &response(403, false, None)).unwrap();
        assert_eq!(code, 126);
        assert_eq!(
            text,
            "taintlock shim: blocked 'gh issue comment 42 --body fictional' (ASI01): fictional policy reason"
        );

        // A 202 without a well-formed pending id is never treated as held.
        let (code, _) =
            shim_exit_for_response(line, &response(202, false, Some("pend_fictional"))).unwrap();
        assert_eq!(code, 126);
        let (code, _) = shim_exit_for_response(line, &response(202, false, None)).unwrap();
        assert_eq!(code, 126);
    }
}
