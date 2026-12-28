//! The configuration directory of Claude Code for one guarded session in the default mode.
//!
//! Claude Code makes `<config dir>/session-env/<id>` before it runs its first hook. If it cannot, it
//! runs no hook, and `--require-hooks` ends the session. So such a session gets a directory of its
//! own next to its temporary directory. The sandbox lets the command read it and write only below
//! `session-env`. The user's own `~/.claude` stays as it is, and nothing under the home directory
//! becomes writable.

use std::ffi::OsStr;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::{symlink, DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

use crate::error::{Result, TaintLockError};
use crate::sandbox::{resolve_canonical_path, SandboxSpec};

pub(crate) const CONFIG_DIR_ENV: &str = "CLAUDE_CONFIG_DIR";
/// The only part of the directory that the command can write to.
pub(crate) const SESSION_STATE: &str = "session-env";
const CREDENTIALS: &str = ".credentials.json";

/// Whether the caller chose a directory already, given the value of `CLAUDE_CONFIG_DIR`. An empty
/// one names none.
pub(crate) fn is_chosen(value: Option<&OsStr>) -> bool {
    value.is_some_and(|dir| !dir.is_empty())
}

/// Make the directory in `session_root`, which is private, new and removed after the session.
/// The caller puts it into the sandbox specification and the environment.
pub(crate) fn create(session_root: &Path, spec: &SandboxSpec) -> Result<PathBuf> {
    let dir = resolve_canonical_path(session_root).join("claude-config");
    if dir.starts_with(&spec.workspace) {
        return Err(TaintLockError::Hook(
            "the temporary directory is inside the workspace, so the command could write its own \
             client settings; set TMPDIR to a directory outside; the command was not started"
                .to_string(),
        ));
    }
    for path in [&dir, &dir.join(SESSION_STATE)] {
        let made = DirBuilder::new().mode(0o700).create(path);
        made.map_err(|err| TaintLockError::io(path, err))?;
    }
    if let Some(credentials) = readable_credentials(spec) {
        let link = dir.join(CREDENTIALS);
        symlink(credentials, &link).map_err(|err| TaintLockError::io(&link, err))?;
    }
    Ok(dir)
}

/// The login of the user, if the policy lets the command read it and it is a plain file that is
/// reached without links and has no other name. The link adds no right: the sandbox decides about
/// the file it leads to, which stays read-only.
fn readable_credentials(spec: &SandboxSpec) -> Option<PathBuf> {
    let path = spec.home_dir.join(".claude").join(CREDENTIALS);
    let below = |dirs: &[PathBuf]| dirs.iter().any(|dir| path.starts_with(dir));
    if !below(&spec.allow_oauth_paths)
        || below(&spec.deny_read)
        || below(&[spec.workspace.clone(), spec.tmpdir.clone()])
    {
        return None;
    }
    let meta = fs::symlink_metadata(&path).ok()?;
    let own = meta.uid() == nix::unistd::geteuid().as_raw();
    let plain = meta.is_file() && meta.nlink() == 1 && own;
    (plain && fs::canonicalize(&path).ok()? == path).then_some(path)
}
