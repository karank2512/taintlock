use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::error::{Result, TaintLockError};

/// Supported coding-agent targets for `taintlock wrap <agent>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentTarget {
    Claude,
    Codex,
}

impl AgentTarget {
    pub fn binary_name(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
        }
    }

    pub fn default_profile_name(self) -> &'static str {
        match self {
            Self::Claude => "claude-code-apikey",
            Self::Codex => "codex-cli",
        }
    }
}

/// Summary returned after wrapping or rolling back an MCP JSON config file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpWrapResult {
    pub target_file: PathBuf,
    pub backup_file: PathBuf,
    pub wrapped_servers: Vec<String>,
    pub skipped_already_wrapped: Vec<String>,
}

/// Compute the deterministic backup path `<file>.taintlock.bak`.
pub fn backup_path_for(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".taintlock.bak");
    PathBuf::from(os)
}

/// Non-destructively wrap every `mcpServers` entry in `mcp_json_path` so it launches
/// through `taintlock mcp-proxy --name <server> --config <cfg> --lock <lock> -- <orig...>`.
///
/// Creates `<file>.taintlock.bak` before writing the modified file. If a server entry is
/// already wrapped by TaintLock, it is left untouched (idempotent). Fails closed on
/// malformed JSON or missing `mcpServers` object.
pub fn wrap_mcp_config_file(
    mcp_json_path: &Path,
    taintlock_bin: &Path,
    config_path: &Path,
    lock_path: &Path,
) -> Result<McpWrapResult> {
    let raw =
        fs::read_to_string(mcp_json_path).map_err(|err| TaintLockError::io(mcp_json_path, err))?;
    let mut root: Value = serde_json::from_str(&raw).map_err(|err| {
        TaintLockError::ConfigParse(format!(
            "invalid JSON in {}: {}",
            mcp_json_path.display(),
            err
        ))
    })?;

    let servers = root
        .get_mut("mcpServers")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| {
            TaintLockError::ConfigValidation(format!(
                "{} does not contain a 'mcpServers' object",
                mcp_json_path.display()
            ))
        })?;

    let mut wrapped_servers = Vec::new();
    let mut skipped_already_wrapped = Vec::new();
    let bin_str = taintlock_bin.to_string_lossy().into_owned();
    let cfg_str = config_path.to_string_lossy().into_owned();
    let lock_str = lock_path.to_string_lossy().into_owned();

    let server_names: Vec<String> = servers.keys().cloned().collect();
    for name in server_names {
        let Some(entry) = servers.get_mut(&name).and_then(Value::as_object_mut) else {
            return Err(TaintLockError::ConfigValidation(format!(
                "mcpServers.{} must be a JSON object",
                name
            )));
        };

        let Some(orig_cmd) = entry
            .get("command")
            .and_then(Value::as_str)
            .map(String::from)
        else {
            // Skip remote URL-only servers rather than silently corrupting them.
            continue;
        };

        let orig_args: Vec<String> = entry
            .get("args")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();

        if is_already_wrapped(&orig_cmd, &orig_args) {
            skipped_already_wrapped.push(name);
            continue;
        }

        let mut new_args = vec![
            "mcp-proxy".to_string(),
            "--name".to_string(),
            name.clone(),
            "--config".to_string(),
            cfg_str.clone(),
            "--lock".to_string(),
            lock_str.clone(),
            "--".to_string(),
            orig_cmd,
        ];
        new_args.extend(orig_args);

        entry.insert("command".to_string(), Value::String(bin_str.clone()));
        entry.insert("args".to_string(), json!(new_args));
        wrapped_servers.push(name);
    }

    let backup_file = backup_path_for(mcp_json_path);
    if !wrapped_servers.is_empty() {
        // Preserve the original unmodified file in .taintlock.bak if no backup exists yet.
        if !backup_file.exists() {
            fs::write(&backup_file, &raw).map_err(|err| TaintLockError::io(&backup_file, err))?;
        }
        let mut pretty = serde_json::to_string_pretty(&root).map_err(|err| {
            TaintLockError::ConfigParse(format!("failed to serialize wrapped JSON: {}", err))
        })?;
        pretty.push('\n');
        fs::write(mcp_json_path, pretty).map_err(|err| TaintLockError::io(mcp_json_path, err))?;
    }

    Ok(McpWrapResult {
        target_file: mcp_json_path.to_path_buf(),
        backup_file,
        wrapped_servers,
        skipped_already_wrapped,
    })
}

/// Restore `mcp_json_path` byte-for-byte from `<file>.taintlock.bak` and remove the backup.
pub fn rollback_mcp_config_file(mcp_json_path: &Path) -> Result<PathBuf> {
    let backup_file = backup_path_for(mcp_json_path);
    if !backup_file.exists() {
        return Err(TaintLockError::CliUsage(format!(
            "cannot rollback {}: backup {} does not exist",
            mcp_json_path.display(),
            backup_file.display()
        )));
    }
    let orig_bytes = fs::read(&backup_file).map_err(|err| TaintLockError::io(&backup_file, err))?;
    fs::write(mcp_json_path, orig_bytes).map_err(|err| TaintLockError::io(mcp_json_path, err))?;
    fs::remove_file(&backup_file).map_err(|err| TaintLockError::io(&backup_file, err))?;
    Ok(backup_file)
}

/// Build the full command vector for `taintlock wrap <claude|codex> -- <extra_args...>`.
pub fn build_agent_command(agent: AgentTarget, extra_args: &[String]) -> Vec<String> {
    let mut cmd = Vec::with_capacity(1 + extra_args.len());
    cmd.push(agent.binary_name().to_string());
    cmd.extend(extra_args.iter().cloned());
    cmd
}

fn is_already_wrapped(cmd: &str, args: &[String]) -> bool {
    let cmd_base = Path::new(cmd)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(cmd);
    cmd_base == "taintlock" && args.first().map(String::as_str) == Some("mcp-proxy")
}
