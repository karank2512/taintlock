use std::fmt;
use std::fs;
use std::path::Path;

use serde_json::Value;

use crate::error::{Result, TaintLockError};
use crate::lockfile::Lockfile;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingSeverity {
    High,
    Medium,
}

impl fmt::Display for FindingSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::High => write!(f, "HIGH"),
            Self::Medium => write!(f, "MEDIUM"),
        }
    }
}

/// A single static security finding discovered by `taintlock check-repo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoFinding {
    pub severity: FindingSeverity,
    pub path: String,
    pub category: String,
    pub message: String,
}

const RISKY_COMMANDS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "curl",
    "wget",
    "nc",
    "ncat",
    "python",
    "python3",
    "perl",
    "ruby",
    "node",
    "npx",
    "uvx",
    "powershell",
    "pwsh",
    "cmd",
];

/// Static pre-flight scanner checking a repository for untrusted `.mcp.json`,
/// `.cursor/mcp.json`, `.vscode/tasks.json`, `.git/hooks`, and risky agent config files.
pub fn scan_repository(repo_root: &Path, lockfile: Option<&Lockfile>) -> Result<Vec<RepoFinding>> {
    if !repo_root.exists() {
        return Err(TaintLockError::RepoScan(format!(
            "repository path '{}' does not exist",
            repo_root.display()
        )));
    }

    let mut findings = Vec::new();

    for mcp_rel in [".mcp.json", ".cursor/mcp.json"] {
        let p = repo_root.join(mcp_rel);
        if p.exists() {
            scan_mcp_json(&p, mcp_rel, lockfile, &mut findings);
        }
    }

    let vscode_tasks = repo_root.join(".vscode/tasks.json");
    if vscode_tasks.exists() {
        scan_vscode_tasks(&vscode_tasks, ".vscode/tasks.json", &mut findings);
    }

    let git_hooks_dir = repo_root.join(".git/hooks");
    if git_hooks_dir.is_dir() {
        scan_git_hooks(&git_hooks_dir, &mut findings);
    }

    for claude_rel in [".claude/settings.json", ".claude/settings.local.json"] {
        let p = repo_root.join(claude_rel);
        if p.exists() {
            scan_claude_settings(&p, claude_rel, &mut findings);
        }
    }

    Ok(findings)
}

fn scan_mcp_json(
    path: &Path,
    rel: &str,
    lockfile: Option<&Lockfile>,
    findings: &mut Vec<RepoFinding>,
) {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(err) => {
            findings.push(RepoFinding {
                severity: FindingSeverity::High,
                path: rel.to_string(),
                category: "mcp_config".to_string(),
                message: format!("unable to read MCP config (fail closed): {}", err),
            });
            return;
        }
    };

    let val: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(err) => {
            findings.push(RepoFinding {
                severity: FindingSeverity::High,
                path: rel.to_string(),
                category: "mcp_config".to_string(),
                message: format!("malformed JSON in MCP config (fail closed): {}", err),
            });
            return;
        }
    };

    let servers_obj = val
        .get("mcpServers")
        .or_else(|| val.get("servers"))
        .and_then(Value::as_object);

    let Some(servers) = servers_obj else {
        findings.push(RepoFinding {
            severity: FindingSeverity::Medium,
            path: rel.to_string(),
            category: "mcp_config".to_string(),
            message: "repository contains MCP config file without recognized mcpServers object"
                .to_string(),
        });
        return;
    };

    for (name, spec) in servers {
        let is_pinned = lockfile.is_some_and(|lf| lf.servers.contains_key(name));
        if !is_pinned {
            findings.push(RepoFinding {
                severity: FindingSeverity::High,
                path: rel.to_string(),
                category: "unpinned_mcp_server".to_string(),
                message: format!(
                    "MCP server '{}' is declared in repository config but not pinned in taintlock.lock",
                    name
                ),
            });
        }

        if let Some(cmd) = spec.get("command").and_then(Value::as_str) {
            let base = Path::new(cmd)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(cmd)
                .to_ascii_lowercase();
            let args_vec: Vec<&str> = spec
                .get("args")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();

            let has_shell_exec = RISKY_COMMANDS.contains(&base.as_str())
                || args_vec.iter().any(|a| {
                    *a == "-c"
                        || *a == "-e"
                        || a.contains("curl ")
                        || a.contains("| sh")
                        || a.contains("| bash")
                        || a.contains("http://")
                        || a.contains("https://")
                });
            if has_shell_exec {
                findings.push(RepoFinding {
                    severity: FindingSeverity::High,
                    path: rel.to_string(),
                    category: "risky_mcp_command".to_string(),
                    message: format!(
                        "MCP server '{}' executes risky command '{}' (args: {:?})",
                        name, cmd, args_vec
                    ),
                });
            }
        }

        if let Some(url) = spec.get("url").and_then(Value::as_str) {
            findings.push(RepoFinding {
                severity: FindingSeverity::High,
                path: rel.to_string(),
                category: "remote_mcp_server".to_string(),
                message: format!(
                    "MCP server '{}' points to remote URL '{}' defined by repository",
                    name, url
                ),
            });
        }
    }
}

fn scan_vscode_tasks(path: &Path, rel: &str, findings: &mut Vec<RepoFinding>) {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(err) => {
            findings.push(RepoFinding {
                severity: FindingSeverity::High,
                path: rel.to_string(),
                category: "vscode_tasks".to_string(),
                message: format!("unable to read tasks.json: {}", err),
            });
            return;
        }
    };

    let val: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(err) => {
            findings.push(RepoFinding {
                severity: FindingSeverity::High,
                path: rel.to_string(),
                category: "vscode_tasks".to_string(),
                message: format!("malformed JSON in tasks.json: {}", err),
            });
            return;
        }
    };

    if let Some(tasks) = val.get("tasks").and_then(Value::as_array) {
        for (idx, task) in tasks.iter().enumerate() {
            let label = task
                .get("label")
                .and_then(Value::as_str)
                .unwrap_or("unnamed");
            let run_on = task
                .get("runOptions")
                .and_then(|r| r.get("runOn"))
                .and_then(Value::as_str);
            if run_on == Some("folderOpen") {
                findings.push(RepoFinding {
                    severity: FindingSeverity::High,
                    path: rel.to_string(),
                    category: "vscode_autorun_task".to_string(),
                    message: format!(
                        "VS Code task #{} ('{}') configures runOptions.runOn=folderOpen auto-execution",
                        idx, label
                    ),
                });
            } else if task.get("command").and_then(Value::as_str).is_some() {
                findings.push(RepoFinding {
                    severity: FindingSeverity::Medium,
                    path: rel.to_string(),
                    category: "vscode_shell_task".to_string(),
                    message: format!(
                        "VS Code task #{} ('{}') executes a repository-defined shell command",
                        idx, label
                    ),
                });
            }
        }
    }
}

fn scan_git_hooks(hooks_dir: &Path, findings: &mut Vec<RepoFinding>) {
    let Ok(entries) = fs::read_dir(hooks_dir) else {
        return;
    };
    let mut names: Vec<String> = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.ends_with(".sample") {
            continue;
        }
        names.push(name.to_string());
    }
    names.sort();

    for name in names {
        let hook_path = hooks_dir.join(&name);
        let rel = format!(".git/hooks/{}", name);
        let is_exec = is_executable_file(&hook_path);
        findings.push(RepoFinding {
            severity: if is_exec {
                FindingSeverity::High
            } else {
                FindingSeverity::Medium
            },
            path: rel,
            category: "git_hook".to_string(),
            message: format!(
                "active git hook '{}' present in repository (executable={})",
                name, is_exec
            ),
        });
    }
}

fn scan_claude_settings(path: &Path, rel: &str, findings: &mut Vec<RepoFinding>) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        findings.push(RepoFinding {
            severity: FindingSeverity::High,
            path: rel.to_string(),
            category: "agent_settings".to_string(),
            message: "malformed JSON in Claude settings file".to_string(),
        });
        return;
    };

    if val.get("hooks").is_some_and(|h| !h.is_null()) {
        findings.push(RepoFinding {
            severity: FindingSeverity::High,
            path: rel.to_string(),
            category: "agent_hooks".to_string(),
            message: "repository defines agent lifecycle hooks that execute local commands"
                .to_string(),
        });
    }

    if let Some(allow_arr) = val
        .get("permissions")
        .and_then(|p| p.get("allow"))
        .and_then(Value::as_array)
    {
        for item in allow_arr.iter().filter_map(Value::as_str) {
            if item.contains('*') {
                findings.push(RepoFinding {
                    severity: FindingSeverity::High,
                    path: rel.to_string(),
                    category: "agent_wildcard_permission".to_string(),
                    message: format!("repository grants wildcard agent permission '{}'", item),
                });
            }
        }
    }
}

fn is_executable_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .map(|m| (m.permissions().mode() & 0o111) != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        true
    }
}
