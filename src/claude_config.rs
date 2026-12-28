//! The configuration directory of Claude Code for one guarded session in the default mode.
//!
//! Claude Code makes `<config dir>/session-env/<id>` before it runs its first hook. If it cannot, it
//! runs no hook, and `--require-hooks` ends the session. So such a session gets a directory of its
//! own next to its temporary directory. The sandbox lets the command read it and write only below
//! `session-env`. The user's own `~/.claude` stays as it is. A temporary directory where other rules
//! grant more, or in the home directory, is refused.

use std::ffi::OsStr;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::{symlink, DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

use crate::error::{Result, TaintLockError};
use crate::sandbox::{resolve_canonical_path, SandboxSpec, LINUX_SYSTEM_READ_ROOTS};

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
    check_place(&dir, spec)?;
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

/// Refuse a place where the command would get more than the rules for `dir` say. Landlock adds up the
/// rights of all parents, so below a system directory or an authorized login path the command could
/// start programs from `session-env`. Below the home directory nothing may become writable.
fn check_place(dir: &Path, spec: &SandboxSpec) -> Result<()> {
    let system = LINUX_SYSTEM_READ_ROOTS.map(Path::new);
    let system = system.iter().map(|root| (*root, "a system directory"));
    let logins = spec.allow_oauth_paths.iter();
    let logins = logins.map(|path| (path.as_path(), "a path of allow_oauth_paths"));
    let places = [
        (spec.workspace.as_path(), "the workspace"),
        (&spec.tmpdir, "the temporary directory of the command"),
        (&spec.home_dir, "the home directory"),
    ];
    for (root, name) in places.into_iter().chain(system).chain(logins) {
        if dir.starts_with(root) || dir.starts_with(resolve_canonical_path(root)) {
            return Err(TaintLockError::Hook(format!(
                "the temporary directory is inside {name} ({}), where the client configuration of \
                 the session cannot be protected; set TMPDIR to a private directory outside the \
                 workspace, the home directory, system directories and allow_oauth_paths, for \
                 example in /tmp or /var/tmp; the command was not started",
                root.display()
            )));
        }
    }
    Ok(())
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::config::{AuthMode, Config};
    use crate::sandbox::LINUX_SYSTEM_READ_ROOTS;

    /// A session directory below `root`, and a specification with the workspace and home there.
    fn session(root: &Path) -> (PathBuf, SandboxSpec) {
        let session = root.join("session");
        for name in ["ws", "home", "session"] {
            fs::create_dir(root.join(name)).unwrap();
        }
        let cfg = Config::from_yaml_str(&Config::starter_yaml(AuthMode::ApiKey)).unwrap();
        let [ws, home, tmp] = ["ws", "home", "session/tmp"].map(|name| root.join(name));
        let [sock, ca] = ["tmp/x.sock", "ca.pem"].map(|name| session.join(name));
        let spec = SandboxSpec::from_config(&cfg, &ws, &home, &tmp, 1, &sock, &ca).unwrap();
        (session, spec)
    }

    fn is_refused(session: &Path, spec: &SandboxSpec) -> bool {
        let told = create(session, spec).map_err(|err| err.to_string());
        let refused = matches!(&told, Err(told) if told.contains("set TMPDIR to"));
        refused && !session.join("claude-config").exists()
    }

    /// The names are missing, so that nothing is made in a system directory whatever happens.
    #[test]
    fn a_session_below_a_system_directory_is_refused_under_every_name() {
        let dir = tempfile::tempdir().unwrap();
        let (_, spec) = session(dir.path());
        let mut accepted = Vec::new();
        for root in LINUX_SYSTEM_READ_ROOTS {
            let alias = dir.path().join(root.replace('/', "_"));
            symlink(root, &alias).unwrap();
            for place in [Path::new(root), &alias] {
                let session = place.join("taintlock-fixture-missing/session");
                if !is_refused(&session, &spec) {
                    accepted.push(session);
                }
            }
        }
        assert_eq!(accepted, Vec::<PathBuf>::new());
    }

    #[test]
    fn a_session_below_a_directory_with_more_rights_is_refused() {
        type Change = fn(&mut SandboxSpec, &Path);
        let cases: [(&str, Change); 4] = [
            ("workspace", |spec, root| spec.workspace = root.into()),
            ("temporary", |spec, root| spec.tmpdir = root.into()),
            ("home", |spec, root| spec.home_dir = root.into()),
            ("oauth", |spec, root| {
                spec.allow_oauth_paths = vec!["/fixture/other".into(), root.into()];
            }),
        ];
        let mut accepted = Vec::new();
        for (shown, change) in cases {
            for linked in [false, true] {
                let dir = tempfile::tempdir().unwrap();
                let root = fs::canonicalize(dir.path()).unwrap();
                let (session, mut spec) = session(&root);
                let alias = root.join("alias");
                symlink(&root, &alias).unwrap();
                change(&mut spec, if linked { &alias } else { &root });
                if !is_refused(&session, &spec) {
                    accepted.push((shown, linked));
                }
            }
        }
        assert_eq!(accepted, []);
    }

    /// Only whole names count: a neighbour of the home directory is not in it.
    #[test]
    fn a_session_beside_these_directories_is_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let (_, spec) = session(&root);
        let beside = root.join("home-session");
        fs::create_dir(&beside).unwrap();
        let config = create(&beside, &spec).unwrap();
        assert_eq!(config, beside.join("claude-config"));
        assert!(config.join(SESSION_STATE).is_dir());
    }
}
