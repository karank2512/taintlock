//! Opt-in, workspace-scoped file reader that records what it opened, returned and supplied.
//!
//! It covers only reads made through it. TaintLock does not observe files an agent opens
//! directly, and nothing here enforces or consults `taint.sensitive_paths`.

use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use crate::audit::{AuditDecision, AuditEvent, AuditLogger, AuditSurface, OwaspTag};
use crate::config::Config;
use crate::error::{Result, TaintLockError};
use crate::ipc::IpcClient;
use crate::provenance::{new_ref, PROVENANCE_SCHEMA, SOURCE_READ_EVENT, SOURCE_SUPPLIED_EVENT};
use crate::sandbox::{checked_workspace, resolve_canonical_path, resolved_deny_read};

pub const FILE_OPENED_EVENT: &str = "source_file_opened";
pub const READ_REFUSED_EVENT: &str = "local_read_refused";
/// Largest file the reader returns.
pub const MAX_READ_BYTES: u64 = 8 * 1024 * 1024;
/// Limit of what the records can show, for display next to any use of the reader.
pub const COVERAGE_NOTE: &str = "only this read was recorded; files an agent opens directly are outside the instrumented path (unsupported)";

/// Bytes returned by `ScopedReader::read`, not yet handed to a client.
#[derive(Debug)]
pub struct ScopedRead {
    pub bytes: Vec<u8>,
    event_ref: String,
    identity: String,
}

pub struct ScopedReader {
    workspace: PathBuf,
    deny_read: Vec<PathBuf>,
    session_id: String,
    audit: Arc<Mutex<AuditLogger>>,
    ipc_client: Option<IpcClient>,
}

impl ScopedReader {
    /// `config_dir` and `home_dir` resolve the workspace exactly as `taintlock run` does.
    /// With an `ipc_client`, every read taints that supervisor session.
    pub fn new(
        cfg: &Config,
        config_dir: &Path,
        home_dir: &Path,
        session_id: impl Into<String>,
        audit: Arc<Mutex<AuditLogger>>,
        ipc_client: Option<IpcClient>,
    ) -> Result<Self> {
        let workspace = checked_workspace(cfg, config_dir, home_dir)?;
        let home = resolve_canonical_path(home_dir);
        Ok(Self {
            deny_read: resolved_deny_read(cfg, &workspace, config_dir, &home),
            workspace,
            session_id: session_id.into(),
            audit,
            ipc_client,
        })
    }

    /// Read one regular file inside the workspace. The read is recorded, and the session
    /// tainted, before any byte is returned.
    ///
    /// The policy has no way to vouch for a local file, so the origin is unverified and the
    /// read is always classified `untrusted`.
    pub async fn read(&self, path: &Path) -> Result<ScopedRead> {
        let (mut file, relative) = match self.open_scoped(path) {
            Ok(opened) => opened,
            Err(reason) => {
                self.record(
                    READ_REFUSED_EVENT,
                    AuditDecision::Deny,
                    json!({"channel": "local_file", "reason": reason}),
                )?;
                return Err(TaintLockError::Sandbox(format!(
                    "scoped read refused: {reason}"
                )));
            }
        };
        let event_ref = new_ref("read")?;
        let identity = format!("workspace:{}", relative.to_string_lossy());
        self.record(
            FILE_OPENED_EVENT,
            AuditDecision::Info,
            self.stage("file_opened", &event_ref, &identity),
        )?;

        let mut bytes = Vec::new();
        file.by_ref()
            .take(MAX_READ_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(TaintLockError::io_no_path)?;
        if bytes.len() as u64 > MAX_READ_BYTES {
            return Err(TaintLockError::Sandbox(
                "scoped read refused: file exceeds the 8 MiB limit".to_string(),
            ));
        }

        let mut details = self.stage("data_returned", &event_ref, &identity);
        details["tool_or_method"] = json!("read-file");
        details["classification"] = json!("untrusted");
        details["basis"] = json!("missing_metadata_default");
        details["policy_rule"] = json!("local_reader.unverified_origin");
        details["raised_state"] = json!(self.ipc_client.is_some());
        details["byte_count"] = json!(bytes.len());
        self.record(SOURCE_READ_EVENT, AuditDecision::Info, details)?;
        if let Some(ipc) = &self.ipc_client {
            let resp = ipc
                .mark_untrusted(AuditSurface::Supervisor, identity.clone())
                .await?;
            if resp.status != 200 {
                return Err(TaintLockError::Ipc(format!(
                    "supervisor rejected the local read taint (status {})",
                    resp.status
                )));
            }
        }
        Ok(ScopedRead {
            bytes,
            event_ref,
            identity,
        })
    }

    /// Record that the bytes were handed to the client. Call only after the write succeeded.
    /// This is not evidence that a model read or understood them.
    pub fn record_supplied(&self, read: &ScopedRead) -> Result<()> {
        self.record(
            SOURCE_SUPPLIED_EVENT,
            AuditDecision::Info,
            self.stage("supplied_to_client", &read.event_ref, &read.identity),
        )
    }

    fn stage(&self, stage: &str, event_ref: &str, identity: &str) -> Value {
        json!({
            "schema": PROVENANCE_SCHEMA,
            "event_ref": event_ref,
            "stage": stage,
            "channel": "local_file",
            "source_identity": identity,
            "coverage": "opt_in_reader_only"
        })
    }

    fn record(&self, event_type: &str, decision: AuditDecision, details: Value) -> Result<()> {
        crate::audit::append_shared(
            &self.audit,
            AuditEvent {
                session_id: self.session_id.clone(),
                surface: AuditSurface::Supervisor,
                event_type: event_type.to_string(),
                owasp_tag: OwaspTag::None,
                decision,
                details,
                timestamp: None,
            },
        )
    }

    fn open_scoped(&self, path: &Path) -> std::result::Result<(File, PathBuf), &'static str> {
        const OUTSIDE: &str = "path is outside the workspace";
        const CHANGED: &str = "path changed while it was being opened";
        const UNAVAILABLE: &str = "file is not available";

        if path.components().any(|c| c == Component::ParentDir) {
            return Err("path contains a parent directory component");
        }
        let requested = self.workspace.join(path);
        let real = fs::canonicalize(&requested).map_err(|_| {
            // Say "outside" for missing outside paths too, so errors do not probe for files.
            if resolve_canonical_path(&requested).starts_with(&self.workspace) {
                UNAVAILABLE
            } else {
                OUTSIDE
            }
        })?;
        let relative = real.strip_prefix(&self.workspace).map_err(|_| OUTSIDE)?;
        if self.deny_read.iter().any(|denied| real.starts_with(denied)) {
            return Err("path is listed in sandbox.deny_read or holds a vaulted secret");
        }

        let file = OpenOptions::new()
            .read(true)
            // Refuse a final symlink swapped in after resolution, and never block on a FIFO.
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(&real)
            .map_err(|_| UNAVAILABLE)?;
        let opened = file.metadata().map_err(|_| UNAVAILABLE)?;
        if !opened.is_file() {
            return Err("path is not a regular file");
        }
        // A parent directory may have been swapped before the open, so check what was opened.
        let now = fs::metadata(&real).map_err(|_| CHANGED)?;
        let unchanged = fs::canonicalize(&requested).is_ok_and(|p| p == real)
            && (now.dev(), now.ino()) == (opened.dev(), opened.ino());
        if !unchanged || !descriptor_is_at(&file, &real) {
            return Err(CHANGED);
        }
        Ok((file, relative.to_path_buf()))
    }
}

/// Ask the kernel where the open descriptor actually points.
#[cfg(target_os = "linux")]
fn descriptor_is_at(file: &File, expected: &Path) -> bool {
    use std::os::unix::io::AsRawFd;
    fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).is_ok_and(|p| p == expected)
}

/// Other platforms rely on the device and inode comparison made by the caller.
#[cfg(not(target_os = "linux"))]
fn descriptor_is_at(_file: &File, _expected: &Path) -> bool {
    true
}
