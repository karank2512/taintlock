use std::fmt;
use std::io;
use std::path::PathBuf;

/// Unified fail-closed error type for TaintLock operations.
/// Secret values must never be embedded in error strings.
#[derive(Debug)]
pub enum TaintLockError {
    Io {
        path: Option<PathBuf>,
        source: io::Error,
    },
    ConfigParse(String),
    ConfigValidation(String),
    LockfileParse(String),
    LockfileValidation(String),
    LockfileMismatch {
        server: String,
        expected: String,
        actual: String,
    },
    AuditFormat {
        line: usize,
        reason: String,
    },
    AuditChainBroken {
        line: usize,
        reason: String,
    },
    Vault(String),
    Ca(String),
    Proxy(String),
    Taint(String),
    Ipc(String),
    Mcp(String),
    Sandbox(String),
    /// Required vendor hooks could not be verified, or the session was invalidated.
    Hook(String),
    /// The command ran, but some of its tool calls are unaccounted for.
    HookIncomplete {
        calls: usize,
        connections: usize,
    },
    ChildTimeout,
    OutputSinkFailure,
    RepoScan(String),
    NotImplemented {
        command: String,
        planned_day: String,
    },
    CliUsage(String),
    /// `taintlock demo` fixture or comparison error.
    Demo(String),
    /// Local pending-approval workflow error. Messages never include absolute paths.
    Pending(String),
}

impl TaintLockError {
    pub fn io(path: impl Into<PathBuf>, source: io::Error) -> Self {
        Self::Io {
            path: Some(path.into()),
            source,
        }
    }

    pub fn io_no_path(source: io::Error) -> Self {
        Self::Io { path: None, source }
    }
}

impl fmt::Display for TaintLockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io {
                path: Some(path),
                source,
            } => write!(f, "I/O error on {}: {}", path.display(), source),
            Self::Io { path: None, source } => write!(f, "I/O error: {}", source),
            Self::ConfigParse(msg) => write!(f, "config parse error: {}", msg),
            Self::ConfigValidation(msg) => write!(f, "config validation error: {}", msg),
            Self::LockfileParse(msg) => write!(f, "lockfile parse error: {}", msg),
            Self::LockfileValidation(msg) => write!(f, "lockfile validation error: {}", msg),
            Self::LockfileMismatch {
                server,
                expected,
                actual,
            } => write!(
                f,
                "lockfile digest mismatch for MCP server '{}': expected {}, got {}",
                server, expected, actual
            ),
            Self::AuditFormat { line, reason } => {
                write!(f, "audit log format error at line {}: {}", line, reason)
            }
            Self::AuditChainBroken { line, reason } => {
                write!(f, "audit hash chain broken at line {}: {}", line, reason)
            }
            Self::Vault(msg) => write!(f, "vault error: {}", msg),
            Self::Ca(msg) => write!(f, "session CA error: {}", msg),
            Self::Proxy(msg) => write!(f, "proxy error: {}", msg),
            Self::Taint(msg) => write!(f, "taint engine error: {}", msg),
            Self::Ipc(msg) => write!(f, "IPC error: {}", msg),
            Self::Mcp(msg) => write!(f, "MCP proxy error: {}", msg),
            Self::Sandbox(msg) => write!(f, "sandbox error: {}", msg),
            Self::Hook(msg) => write!(f, "hook enforcement error: {}", msg),
            Self::HookIncomplete { calls, connections } => write!(
                f,
                "hook evidence is incomplete: {calls} admitted tool calls have no completion and {connections} supervisor connections did not finish; the session is not verified"
            ),
            Self::ChildTimeout => write!(
                f,
                "sandbox error: confined child command exceeded execution timeout"
            ),
            Self::OutputSinkFailure => {
                write!(f, "sandbox error: supervised output could not be delivered")
            }
            Self::RepoScan(msg) => write!(f, "repository check failed: {}", msg),
            Self::NotImplemented {
                command,
                planned_day,
            } => write!(
                f,
                "command '{}' is not yet implemented (scheduled for {}); failing closed",
                command, planned_day
            ),
            Self::CliUsage(msg) => write!(f, "CLI error: {}", msg),
            Self::Demo(msg) => write!(f, "demo error: {}", msg),
            Self::Pending(msg) => write!(f, "SIMULATED pending workflow error: {}", msg),
        }
    }
}

impl std::error::Error for TaintLockError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

pub type Result<T> = std::result::Result<T, TaintLockError>;
