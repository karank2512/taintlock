//! The opt-in compose mode (Linux only): the agent runs in an outer bubblewrap box, and its shell
//! commands run one level further in, in the sandbox that Claude Code builds itself. `THREAT_MODEL.md`
//! section 5 says what that gives and what it gives up.
//!
//! This module decides whether a session may ask for that mode, generates the settings that turn the
//! vendor's sandbox on, describes the box, and tries the box out before it is used. A box is an
//! allowlist: a path that no mount names does not exist in it.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::SocketAddr;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use nix::sys::signal::{killpg, Signal};
use nix::unistd::Pid;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

use crate::audit::AuditLogger;
use crate::boxinit::{InitSpec, INIT_SCHEMA};
use crate::config::{AuthMode, Config, SandboxMode};
use crate::error::{Result, TaintLockError};
use crate::hook_adapter::parse_strict_object;
use crate::hook_guard::{HookGuard, HookLaunch};
use crate::hook_policy::HookVendor;
use crate::lockfile::lowercase_hex;
use crate::sandbox::{
    expand_path, prepare_sandboxed_command, resolve_canonical_path, resolved_deny_read,
    PreparedSandboxCommand, SandboxSpec,
};
use crate::shell_door::{
    start_agent_bridge, start_shell_door, start_socks_stub, DoorCounts, DoorHandle, DoorRecords,
    ShellDoor,
};
use crate::taint::{mint_random_hex_token, ApprovalGate, NonInteractiveDenyGate, TaintEngine};

/// Paths under the home directory that hold credentials or an agent's own state. The shell never
/// sees them, and no policy entry can bind one of them into the box for it.
pub const COMPOSE_SENSITIVE_HOME: [&str; 17] = [
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".netrc",
    ".git-credentials",
    ".config/gh",
    ".config/gcloud",
    ".azure",
    ".docker/config.json",
    ".npmrc",
    ".pypirc",
    ".cargo/credentials.toml",
    ".cargo/credentials",
    ".claude",
    ".claude.json",
    ".codex",
];

/// Ports on the loopback of the box. It has a network namespace of its own, so they cannot collide
/// with the host, and they lie below the range the kernel hands out by itself. Being fixed, they can
/// stand in settings that are pinned by digest.
pub const BOX_AGENT_PORT: u16 = 28771;
pub const BOX_SHELL_PORT: u16 = 28772;
pub const BOX_SOCKS_PORT: u16 = 28773;

pub(crate) const NOTICE: &str =
    "taintlock notice: compose mode: the agent's shell runs inside Claude Code's sandbox and \
     reaches the network only through TaintLock's shell door; see THREAT_MODEL.md section 5";
pub(crate) const DENY_NOTICE: &str =
    "taintlock notice: compose mode: the agent's shell runs inside Claude Code's sandbox and \
     reaches the network only through TaintLock's shell door; see THREAT_MODEL.md section 5; \
     shell_network_write: deny closes that door from the first call on";

/// A refusal before the command started.
pub(crate) fn refuse(why: impl std::fmt::Display) -> TaintLockError {
    TaintLockError::Sandbox(format!("compose mode: {why}; the command was not started"))
}

/// What a caller can choose about a session in compose mode.
#[derive(Debug, Clone, Default)]
pub struct ComposeOptions {
    /// Tools to use in place of those the host is searched for. Only tests name them.
    #[doc(hidden)]
    pub tools: Option<ComposeTools>,
}

/// The mode of a session, from the command line and the policy. `None` is the default mode.
pub fn requested(flag: Option<SandboxMode>, policy: SandboxMode) -> Result<Option<ComposeOptions>> {
    match (flag, policy) {
        (Some(SandboxMode::Default), SandboxMode::ComposeBwrap) => Err(refuse(
            "the policy asks for it and --sandbox-mode default would turn it off",
        )),
        (Some(SandboxMode::ComposeBwrap), _) | (None, SandboxMode::ComposeBwrap) => {
            Ok(Some(ComposeOptions::default()))
        }
        (_, SandboxMode::Default) => Ok(None),
    }
}

/// Told when a policy has settings that only compose mode reads and the session does not use it.
pub(crate) fn unused_keys_notice(cfg: &Config) -> Option<&'static str> {
    let set = !cfg.egress.shell_hosts.is_empty() || !cfg.sandbox.compose_read_paths.is_empty();
    set.then_some(
        "taintlock notice: egress.shell_hosts and sandbox.compose_read_paths have no effect \
         without --sandbox-mode compose-bwrap",
    )
}

/// Checks of a launch that need nothing but its description.
pub struct ComposePlan;

impl ComposePlan {
    pub fn platform(os: &str) -> Result<()> {
        if os == "linux" {
            return Ok(());
        }
        Err(refuse(
            "built and checked on Linux only; macOS is UNVERIFIED and refused",
        ))
    }

    /// Refuse a launch that could not keep the vendor's sandbox on and strict.
    pub fn check(hooks: Option<(HookVendor, HookLaunch)>, enable_shims: bool) -> Result<()> {
        Self::platform(std::env::consts::OS)?;
        match hooks {
            None => Err(refuse(
                "needs --require-hooks claude with a pinned Claude Code binary",
            )),
            Some((HookVendor::Codex, _)) => Err(refuse("is not available for Codex")),
            Some((_, HookLaunch::ArbitraryCommand)) => {
                Err(refuse("starts only the pinned Claude Code binary"))
            }
            Some(_) if enable_shims => {
                Err(refuse("replaces the shims; do not pass --enable-shims"))
            }
            Some(_) => Ok(()),
        }
    }
}

/// What the pinned vendor settings deny to the shell: absolute paths, sorted, each once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeRender {
    pub deny_read: Vec<PathBuf>,
    pub deny_write: Vec<PathBuf>,
}

impl ComposeRender {
    /// The lists for one policy, home and workspace. `base_dir` is the directory of the policy file
    /// and `manifest` the hook manifest, which tells where everything else is.
    pub fn from_policy(
        cfg: &Config,
        workspace: &Path,
        base_dir: &Path,
        home: &Path,
        manifest: &Path,
    ) -> Result<Self> {
        let home = resolve_canonical_path(home);
        let resolved =
            |entry: &String| resolve_canonical_path(&expand_path(entry, workspace, &home));
        let mut deny_read = BTreeSet::from([manifest.to_path_buf()]);
        deny_read.extend(COMPOSE_SENSITIVE_HOME.map(|p| resolve_canonical_path(&home.join(p))));
        deny_read.extend(resolved_deny_read(cfg, workspace, base_dir, &home));
        if cfg.profile.auth_mode == AuthMode::OauthCompat {
            deny_read.extend(cfg.sandbox.allow_oauth_paths.iter().map(resolved));
        }
        let deny_write: BTreeSet<_> = cfg.sandbox.deny_write.iter().map(resolved).collect();
        for path in deny_read.iter().chain(&deny_write) {
            // The vendor skips what looks like a pattern to it, and then nothing denies the path.
            let plain = path
                .to_str()
                .is_some_and(|p| !p.contains(['*', '?', '[', ']']));
            if !plain {
                return Err(refuse(format!(
                    "the denied path {} looks like a pattern to the vendor sandbox",
                    path.display()
                )));
            }
        }
        Ok(Self {
            deny_read: deny_read.into_iter().collect(),
            deny_write: deny_write.into_iter().collect(),
        })
    }

    /// The `sandbox` entry of the pinned settings: on, strict, and without a way around it.
    pub(crate) fn vendor_sandbox(&self) -> Value {
        json!({
            "enabled": true,
            "failIfUnavailable": true,
            "allowUnsandboxedCommands": false,
            "autoAllowBashIfSandboxed": false,
            "excludedCommands": [],
            "network": {"httpProxyPort": BOX_SHELL_PORT, "socksProxyPort": BOX_SOCKS_PORT},
            "filesystem": {"denyRead": self.deny_read, "denyWrite": self.deny_write},
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Tools
// ---------------------------------------------------------------------------------------------

/// Where the tools may lie. `PATH` is not asked: whoever starts a session may have changed it.
const TOOL_DIRS: [&str; 3] = ["/usr/bin", "/bin", "/usr/local/bin"];
const TOOL_LIMIT: Duration = Duration::from_secs(5);
/// The first bubblewrap that has every option the box uses.
const MIN_BWRAP: [u32; 3] = [0, 8, 0];

/// A program by its canonical path, the digest of its content and what it says its version is.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PinnedTool {
    pub path: PathBuf,
    pub sha256: String,
    pub version: String,
}

/// The two programs that compose mode needs on the host. The vendor's sandbox finds the same two in
/// the box; TaintLock itself only starts bubblewrap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposeTools {
    pub bwrap: PinnedTool,
    pub socat: PinnedTool,
}

impl ComposeTools {
    /// Find both, and refuse one that anybody but root could have replaced.
    pub fn locate() -> Result<Self> {
        Self::locate_in(&TOOL_DIRS, 0)
    }

    /// `locate` in other directories, for files of `owner`.
    #[doc(hidden)]
    pub fn locate_in(dirs: &[impl AsRef<Path>], owner: u32) -> Result<Self> {
        let find = |name: &str| {
            let mut candidates = dirs.iter().map(|dir| dir.as_ref().join(name));
            let found = candidates.find(|path| path.is_file());
            fs::canonicalize(found?).ok()
        };
        let bwrap = find("bwrap").ok_or_else(|| missing("bubblewrap (bwrap)"))?;
        check_tool(&bwrap, "bwrap", owner)?;
        if mode_of(&bwrap) & 0o4000 != 0 {
            return Err(refuse("a setuid bubblewrap is not supported"));
        }
        let bwrap = PinnedTool {
            version: bwrap_version(&bwrap)
                .filter(|version| recent_enough(version))
                .ok_or_else(|| refuse("bubblewrap is older than 0.8.0"))?,
            sha256: digest_of(&bwrap)?,
            path: bwrap,
        };
        let socat = find("socat").ok_or_else(|| missing("socat"))?;
        check_tool(&socat, "socat", owner)?;
        let socat = PinnedTool {
            version: socat_version(&socat).ok_or_else(|| refuse("socat does not run"))?,
            sha256: digest_of(&socat)?,
            path: socat,
        };
        Ok(Self { bwrap, socat })
    }

    /// Named files that nothing was checked about. Only tests start a session with them.
    #[doc(hidden)]
    pub fn unchecked(bwrap: PathBuf, socat: PathBuf) -> Self {
        let named = |path| PinnedTool {
            path,
            ..PinnedTool::default()
        };
        Self {
            bwrap: named(bwrap),
            socat: named(socat),
        }
    }

    /// The facts about files that were only named.
    #[doc(hidden)]
    pub fn pinned(&self) -> Result<Self> {
        let pin = |tool: &PinnedTool, name: &str, version: fn(&Path) -> Option<String>| {
            let path = fs::canonicalize(&tool.path).map_err(|_| missing(name))?;
            Ok::<_, TaintLockError>(PinnedTool {
                sha256: digest_of(&path)?,
                version: version(&path).unwrap_or_else(|| "unknown".to_string()),
                path,
            })
        };
        Ok(Self {
            bwrap: pin(&self.bwrap, "bubblewrap (bwrap)", bwrap_version)?,
            socat: pin(&self.socat, "socat", socat_version)?,
        })
    }
}

fn missing(name: &str) -> TaintLockError {
    refuse(format!(
        "{name} was not found in /usr/bin, /bin or /usr/local/bin"
    ))
}

fn mode_of(path: &Path) -> u32 {
    fs::metadata(path).map_or(0, |meta| meta.mode())
}

/// A program that belongs to `owner`, in directories of root or `owner`, and that nobody else can
/// change.
fn check_tool(path: &Path, name: &str, owner: u32) -> Result<()> {
    let ours = |path: &Path, is_dir: bool| {
        fs::symlink_metadata(path).is_ok_and(|meta| {
            let sticky = is_dir && meta.mode() & 0o1000 != 0;
            meta.is_dir() == is_dir
                && (meta.uid() == owner || is_dir && meta.uid() == 0)
                && (meta.mode() & 0o022 == 0 || sticky)
        })
    };
    let kept = ours(path, false)
        && mode_of(path) & 0o111 != 0
        && path.ancestors().skip(1).all(|dir| ours(dir, true));
    if !kept {
        return Err(refuse(format!(
            "{name} is not a root-owned file that only root can change"
        )));
    }
    Ok(())
}

fn digest_of(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path).map_err(|err| TaintLockError::io(path, err))?;
    let mut hasher = Sha256::new();
    io::copy(&mut file, &mut hasher).map_err(|err| TaintLockError::io(path, err))?;
    Ok(lowercase_hex(&hasher.finalize()))
}

/// What a program prints when it is asked for its version, if it succeeds.
fn asked(path: &Path, argument: &str) -> Option<String> {
    let mut command = Command::new(path);
    command.arg(argument).env_clear();
    let out = run_limited(&mut command, TOOL_LIMIT)?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

fn bwrap_version(path: &Path) -> Option<String> {
    let text = asked(path, "--version")?;
    text.trim().strip_prefix("bubblewrap ").map(str::to_string)
}

fn socat_version(path: &Path) -> Option<String> {
    let text = asked(path, "-V")?;
    let (_, after) = text.split_once("socat version ")?;
    after.split_whitespace().next().map(str::to_string)
}

fn recent_enough(version: &str) -> bool {
    let parts: Option<Vec<u32>> = version.split('.').map(|part| part.parse().ok()).collect();
    parts.is_some_and(|parts| parts.len() == 3 && parts[..] >= MIN_BWRAP[..])
}

/// How a program ended and what it printed. `status` and `stdout` as in `std::process::Output`.
pub(crate) struct Ran {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
}

/// More than any answer that is waited for here.
const MAX_ANSWER_BYTES: u64 = 64 * 1024;

/// Run a program without input in a process group of its own. `None` if it does not start or does
/// not end in time; then its whole group is killed. It is waited for on this thread, because a box
/// dies with the thread that started it.
pub(crate) fn run_limited(command: &mut Command, limit: Duration) -> Option<Ran> {
    let mut child = command
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let (sender, answer) = mpsc::channel();
    let stdout = child.stdout.take()?;
    std::thread::spawn(move || {
        let mut text = Vec::new();
        let _ = stdout.take(MAX_ANSWER_BYTES).read_to_end(&mut text);
        let _ = sender.send(text);
    });
    let deadline = Instant::now() + limit;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            _ => break None,
        }
    };
    if status.is_none() {
        if let Ok(group) = i32::try_from(child.id()) {
            let _ = killpg(Pid::from_raw(group), Signal::SIGKILL);
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    // A process that is left over could hold the other end of the pipe open.
    let stdout = answer.recv_timeout(Duration::from_secs(1));
    Some(Ran {
        status: status?,
        stdout: stdout.ok()?,
    })
}

// ---------------------------------------------------------------------------------------------
// The box
// ---------------------------------------------------------------------------------------------

/// Longest temporary directory, in bytes. The address of a Unix socket holds 107, and the vendor
/// appends `/claude-socks-<16 hex digits>.sock`.
pub const MAX_COMPOSE_TMPDIR_BYTES: usize = 72;

pub fn check_tmpdir(tmpdir: &Path) -> Result<()> {
    if tmpdir.as_os_str().len() > MAX_COMPOSE_TMPDIR_BYTES {
        return Err(refuse(format!(
            "the temporary directory is longer than {MAX_COMPOSE_TMPDIR_BYTES} bytes, so Claude \
             Code's sandbox could not create its bridge sockets; set TMPDIR to a shorter private \
             directory"
        )));
    }
    Ok(())
}

/// `.claude` in the workspace. The box binds it read-only, so that no project settings can appear
/// during a session. One that had to be created for that is removed again if it is still empty.
#[derive(Debug)]
pub struct ProjectDir {
    path: PathBuf,
    created: bool,
}

impl ProjectDir {
    pub fn ensure(workspace: &Path) -> Result<Self> {
        let path = workspace.join(".claude");
        let created = match fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => true,
            Err(err) if err.kind() == ErrorKind::AlreadyExists => false,
            Err(err) => return Err(TaintLockError::io(&path, err)),
        };
        Ok(Self { path, created })
    }

    /// Whether this session created it.
    pub fn created(&self) -> bool {
        self.created
    }

    /// Remove it if this session created it and nothing was put there. Says whether it is gone.
    pub fn remove(&mut self) -> bool {
        std::mem::take(&mut self.created) && fs::remove_dir(&self.path).is_ok()
    }
}

impl Drop for ProjectDir {
    fn drop(&mut self) {
        self.remove();
    }
}

/// `<session>/box`: the sockets, the specifications and what hides a denied path. The box shows it
/// read-only.
#[derive(Debug)]
pub struct BoxDir {
    path: PathBuf,
}

impl BoxDir {
    pub fn create(session: &Path) -> Result<Self> {
        let dir = Self {
            path: session.join("box"),
        };
        let made = |mode: u32, path: &Path| {
            let made = fs::DirBuilder::new().mode(mode).create(path);
            made.map_err(|err| TaintLockError::io(path, err))
        };
        made(0o700, &dir.path)?;
        made(0o000, &dir.path.join("denied.d"))?;
        write_new(&dir.path.join("denied"), b"", 0o000)?;
        let init = InitSpec {
            schema: INIT_SCHEMA.to_string(),
            dir: dir.path.clone(),
            forward: [
                (BOX_AGENT_PORT, AGENT_SOCKET),
                (BOX_SHELL_PORT, SHELL_SOCKET),
                (BOX_SOCKS_PORT, SOCKS_SOCKET),
            ]
            .map(|(port, name)| (port, name.to_string()))
            .into(),
        };
        write_new(&dir.path.join("init.json"), &encode(&init)?, 0o400)?;
        Ok(dir)
    }
}

impl Drop for BoxDir {
    fn drop(&mut self) {
        // A directory without any permission cannot be listed, which removing a tree does first.
        let _ = fs::remove_dir(self.path.join("denied.d"));
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| refuse("a specification could not be encoded"))
}

fn write_new(path: &Path, content: &[u8], mode: u32) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true).mode(mode);
    let written = options.open(path).and_then(|mut f| f.write_all(content));
    written.map_err(|err| TaintLockError::io(path, err))
}

pub const AGENT_SOCKET: &str = "a.sock";
pub const SHELL_SOCKET: &str = "s.sock";
pub const SOCKS_SOCKET: &str = "k.sock";

/// What a box is made for. Every path but those in the policy is canonical.
pub struct BoxRequest<'a> {
    pub cfg: &'a Config,
    /// Directory of the policy file.
    pub base_dir: &'a Path,
    pub home: &'a Path,
    pub workspace: &'a Path,
    pub session: &'a Path,
    pub tools: &'a ComposeTools,
    pub taintlock_bin: &'a Path,
    pub vendor_bin: &'a Path,
    /// Single files that the session needs, wherever they lie.
    pub files: &'a [PathBuf],
}

/// The outer box as data: which paths it shows and how. Everything else does not exist in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxSpec {
    pub bwrap: PathBuf,
    pub taintlock: PathBuf,
    /// System directories. With a target it is a symbolic link, as on the host.
    pub system: Vec<(PathBuf, Option<PathBuf>)>,
    /// An empty directory in the box.
    pub home: PathBuf,
    pub workspace: PathBuf,
    pub session: PathBuf,
    pub read_only: Vec<PathBuf>,
    /// Denied paths that exist, and whether each is a directory.
    pub masks: Vec<(PathBuf, bool)>,
    pub write_protected: Vec<PathBuf>,
    /// Denied paths that would lie in the box but do not exist, so nothing can cover them.
    pub unprotected_missing: usize,
}

const SYSTEM_DIRS: [&str; 3] = ["/usr", "/etc", "/opt"];
const SYSTEM_LINKS: [&str; 6] = ["/bin", "/sbin", "/lib", "/lib64", "/lib32", "/libx32"];
/// Made anew in the box. What the host has there holds sockets and the state of other programs.
const PRIVATE_DIRS: [&str; 5] = ["/proc", "/dev", "/tmp", "/run", "/var"];
/// Never bound as a whole, whoever asks for it.
const BROAD_DIRS: [&str; 7] = ["/", "/home", "/root", "/srv", "/mnt", "/media", "/sys"];

impl BoxSpec {
    /// Check that the mounts of the box cannot undo one another, and describe them.
    pub fn build(request: &BoxRequest) -> Result<Self> {
        let BoxRequest { cfg, .. } = request;
        let home = resolve_canonical_path(request.home);
        let workspace = request.workspace.to_path_buf();
        let session = request.session.to_path_buf();
        if home.starts_with(&workspace) {
            return Err(refuse("the home directory is inside the workspace"));
        }
        if session.starts_with(&workspace) || workspace.starts_with(&session) {
            return Err(refuse(
                "the session directory and the workspace contain one another",
            ));
        }
        let system_roots = SYSTEM_DIRS.iter().chain(&SYSTEM_LINKS).chain(&PRIVATE_DIRS);
        if let Some(root) = system_roots
            .chain(&BROAD_DIRS)
            .find(|root| Path::new(root).starts_with(&workspace))
        {
            return Err(refuse(format!("the workspace would cover {root}")));
        }
        for name in [AGENT_SOCKET, SHELL_SOCKET, SOCKS_SOCKET] {
            SocketAddr::from_pathname(session.join("box").join(name)).map_err(|_| {
                refuse(
                    "the temporary directory cannot hold the box sockets; set TMPDIR to a shorter \
                     private directory",
                )
            })?;
        }
        check_project_dir(&workspace.join(".claude"))?;

        let mut spec = Self {
            bwrap: request.tools.bwrap.path.clone(),
            taintlock: request.taintlock_bin.to_path_buf(),
            system: system_mounts(),
            home,
            workspace,
            session,
            read_only: Vec::new(),
            masks: Vec::new(),
            write_protected: Vec::new(),
            unprotected_missing: 0,
        };
        let resolved = |entry: &String| {
            resolve_canonical_path(&expand_path(entry, &spec.workspace, &spec.home))
        };
        let mut denied: BTreeSet<_> =
            resolved_deny_read(cfg, &spec.workspace, request.base_dir, &spec.home)
                .into_iter()
                .collect();
        denied.extend(COMPOSE_SENSITIVE_HOME.map(|p| resolve_canonical_path(&spec.home.join(p))));
        let mut read_only: BTreeSet<_> = request.files.iter().cloned().collect();
        if cfg.profile.auth_mode == AuthMode::OauthCompat {
            read_only.extend(cfg.sandbox.allow_oauth_paths.iter().map(resolved));
        }
        for path in cfg.sandbox.compose_read_paths.iter().map(resolved) {
            // The policy knows such a place by name only, not where links lead.
            if denied.iter().any(|denied| path.starts_with(denied)) {
                return Err(refuse(format!(
                    "{} holds credentials or is denied by the policy, so the box cannot show it",
                    path.display()
                )));
            }
            read_only.insert(path);
        }
        for path in &read_only {
            spec.check_read_only(path)?;
        }
        let write_denied: BTreeSet<_> = cfg.sandbox.deny_write.iter().map(resolved).collect();
        spec.read_only = read_only.into_iter().collect();

        for path in denied {
            if spec.read_only.contains(&path) || !spec.shows(&path) || spec.is_masked(&path) {
                continue;
            }
            match fs::symlink_metadata(&path) {
                Ok(meta) => spec.masks.push((path, meta.is_dir())),
                Err(_) => spec.unprotected_missing += 1,
            }
        }
        for path in write_denied {
            if !path.starts_with(&spec.workspace) || spec.is_masked(&path) {
                continue;
            }
            match path.exists() {
                true => spec.write_protected.push(path),
                false => spec.unprotected_missing += 1,
            }
        }
        for (name, path) in [
            ("the taintlock binary", request.taintlock_bin),
            ("the vendor binary", request.vendor_bin),
            ("bwrap", &request.tools.bwrap.path),
            ("socat", &request.tools.socat.path),
        ] {
            if !spec.shows(path) || spec.is_writable(path) || spec.is_masked(path) {
                return Err(refuse(format!(
                    "{name} is not visible in the box; add its directory to \
                     sandbox.compose_read_paths"
                )));
            }
        }
        // `argv` is text.
        if spec.paths().any(|path| path.to_str().is_none()) {
            return Err(refuse("a path of the box is not valid UTF-8"));
        }
        Ok(spec)
    }

    fn paths(&self) -> impl Iterator<Item = &PathBuf> {
        [
            &self.bwrap,
            &self.taintlock,
            &self.home,
            &self.workspace,
            &self.session,
        ]
        .into_iter()
        .chain(self.system.iter().filter_map(|(_, target)| target.as_ref()))
        .chain(&self.read_only)
        .chain(self.masks.iter().map(|(path, _)| path))
        .chain(&self.write_protected)
    }

    /// Refuse what a later mount would cover, or what would cover an earlier one.
    fn check_read_only(&self, path: &Path) -> Result<()> {
        let tmpdir = self.tmpdir();
        let kept = [&self.workspace, &self.home, &self.session, &tmpdir];
        let special = ["/proc", "/dev"].iter().any(|dir| path.starts_with(dir));
        let broad = PRIVATE_DIRS.iter().chain(&BROAD_DIRS);
        if kept.iter().any(|kept| kept.starts_with(path))
            || path.starts_with(&self.workspace)
            || path.starts_with(&tmpdir)
            || special
            || broad.map(Path::new).any(|dir| dir == path)
        {
            return Err(refuse(format!(
                "the read-only path {} would cover or be covered by another part of the box",
                path.display()
            )));
        }
        if !path.exists() {
            return Err(refuse(format!(
                "the read-only path {} does not exist",
                path.display()
            )));
        }
        Ok(())
    }

    fn tmpdir(&self) -> PathBuf {
        self.session.join("tmp")
    }

    fn is_writable(&self, path: &Path) -> bool {
        path.starts_with(&self.workspace) || path.starts_with(self.tmpdir())
    }

    /// Whether the box has the host's `path`, masked or not.
    fn shows(&self, path: &Path) -> bool {
        if self.is_writable(path) || self.read_only.iter().any(|shown| path.starts_with(shown)) {
            return true;
        }
        let empty =
            path.starts_with(&self.home) || PRIVATE_DIRS.iter().any(|dir| path.starts_with(dir));
        let mut system = self.system.iter().filter(|(_, target)| target.is_none());
        !empty && system.any(|(dir, _)| path.starts_with(dir))
    }

    fn is_masked(&self, path: &Path) -> bool {
        self.masks.iter().any(|(mask, _)| path.starts_with(mask))
    }

    /// Arguments of bubblewrap that run `command` in the box. The order matters: a later mount lies
    /// over an earlier one, and the root becomes read-only last.
    pub fn argv(&self, command: &[String]) -> Vec<String> {
        let text = |path: &Path| path.to_string_lossy().into_owned();
        let mut argv: Vec<String> = [
            "--unshare-user",
            "--unshare-net",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-cgroup-try",
            "--die-with-parent",
        ]
        .map(str::to_string)
        .into();
        let mut add = |option: &str, paths: &[&Path]| {
            argv.push(option.to_string());
            argv.extend(paths.iter().map(|path| text(path)));
        };
        for (path, target) in &self.system {
            match target {
                Some(target) => add("--symlink", &[target, path]),
                None => add("--ro-bind", &[path, path]),
            }
        }
        add("--proc", &[Path::new("/proc")]);
        add("--dev", &[Path::new("/dev")]);
        add("--tmpfs", &[Path::new("/tmp")]);
        add("--dir", &[Path::new("/run")]);
        add("--dir", &[Path::new("/var")]);
        add("--perms", &[Path::new("0700")]);
        add("--tmpfs", &[&self.home]);
        for path in &self.read_only {
            add("--ro-bind", &[path, path]);
        }
        let dir = self.session.join("box");
        let tmpdir = self.tmpdir();
        let project = self.workspace.join(".claude");
        add("--ro-bind", &[&dir, &dir]);
        add("--bind", &[&self.workspace, &self.workspace]);
        add("--bind", &[&tmpdir, &tmpdir]);
        add("--ro-bind", &[&project, &project]);
        // One that holds a masked path would bring it back, so it goes below the mask.
        let holds_mask = |path: &PathBuf| self.masks.iter().any(|(mask, _)| mask.starts_with(path));
        let (below, above): (Vec<_>, Vec<_>) = self
            .write_protected
            .iter()
            .partition(|path| holds_mask(path));
        for path in below {
            add("--ro-bind", &[path, path]);
        }
        for (path, is_dir) in &self.masks {
            let source = dir.join(if *is_dir { "denied.d" } else { "denied" });
            add("--ro-bind", &[&source, path]);
        }
        for path in above {
            add("--ro-bind", &[path, path]);
        }
        add("--remount-ro", &[Path::new("/")]);
        add("--chdir", &[&self.workspace]);
        add("--", &[&self.taintlock]);
        add("__box-init", &[]);
        add("--spec", &[&dir.join("init.json")]);
        add("--", &[]);
        argv.extend(command.iter().cloned());
        argv
    }

    fn probe(&self, trial: &Trial, nonce: &str, host_port: u16) -> ProbeSpec {
        let dir = self.session.join("box");
        let mounts = self.read_only.iter().chain([&self.workspace]).cloned();
        ProbeSpec {
            schema: PROBE_SPEC_SCHEMA.to_string(),
            nonce: nonce.to_string(),
            host_port,
            workspace: self.workspace.clone(),
            tmpdir: self.tmpdir(),
            home: self.home.clone(),
            mounts: mounts.chain([dir.clone(), self.tmpdir()]).collect(),
            box_dir: dir,
            masks: self.masks.iter().map(|(path, _)| path.clone()).collect(),
            taintlock: self.taintlock.clone(),
            bwrap: self.bwrap.clone(),
            socat: trial.tools.socat.path.clone(),
            vendor: trial.vendor.to_path_buf(),
            settings: trial.settings.to_path_buf(),
        }
    }
}

fn system_mounts() -> Vec<(PathBuf, Option<PathBuf>)> {
    let dirs = SYSTEM_DIRS.iter().map(Path::new).filter(|dir| dir.is_dir());
    let mut mounts: Vec<_> = dirs.map(|dir| (dir.to_path_buf(), None)).collect();
    for path in SYSTEM_LINKS.map(PathBuf::from) {
        match fs::read_link(&path) {
            Ok(target) => mounts.push((path, Some(target))),
            Err(_) if path.is_dir() => mounts.push((path, None)),
            Err(_) => {}
        }
    }
    mounts
}

fn check_project_dir(path: &Path) -> Result<()> {
    let plain = fs::symlink_metadata(path)
        .is_ok_and(|meta| meta.is_dir() && meta.uid() == nix::unistd::geteuid().as_raw());
    if !plain {
        return Err(refuse(format!(
            "{} is not a plain directory of this user",
            path.display()
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Environment
// ---------------------------------------------------------------------------------------------

/// Variables of the supervisor that the command keeps. Everything else it has is set for it.
const KEPT_ENV: [&str; 13] = [
    "TERM",
    "COLORTERM",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LC_MESSAGES",
    "TZ",
    "USER",
    "LOGNAME",
    "SHELL",
    "COLUMNS",
    "LINES",
    "NO_COLOR",
];

pub fn kept_env(vars: impl IntoIterator<Item = (OsString, OsString)>) -> Vec<(String, String)> {
    vars.into_iter()
        .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
        .filter(|(name, _)| KEPT_ENV.contains(&name.as_str()))
        .collect()
}

/// The first program called `name` that a lookup in `dirs` finds.
pub(crate) fn find_program(name: &str, dirs: impl IntoIterator<Item = PathBuf>) -> Option<PathBuf> {
    let mut candidates = dirs.into_iter().map(|dir| dir.join(name));
    let found = candidates.find(|path| path.is_file() && mode_of(path) & 0o111 != 0)?;
    fs::canonicalize(found).ok()
}

/// `PATH` for the box: the entries of `path` that exist in it and that the command cannot write to.
/// The vendor finds its tools by name, so a program that the agent planted could otherwise take the
/// place of the sandbox.
pub fn box_path(path: &OsStr, spec: &BoxSpec, tools: &ComposeTools) -> Result<String> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    for entry in std::env::split_paths(path).filter(|entry| entry.is_absolute()) {
        let Ok(dir) = fs::canonicalize(&entry) else {
            continue;
        };
        let usable = dir.is_dir() && spec.shows(&dir) && !spec.is_writable(&dir);
        if usable && !spec.is_masked(&dir) && !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    let ours = |name: &str, tool: &PinnedTool| {
        find_program(name, dirs.iter().cloned()).as_ref() == Some(&tool.path)
    };
    if !ours("bwrap", &tools.bwrap) || !ours("socat", &tools.socat) {
        return Err(refuse(
            "PATH inside the box would find another bwrap or socat",
        ));
    }
    let joined = std::env::join_paths(&dirs).ok();
    joined
        .and_then(|path| path.into_string().ok())
        .ok_or_else(|| refuse("PATH is not valid UTF-8"))
}

// ---------------------------------------------------------------------------------------------
// The trial
// ---------------------------------------------------------------------------------------------

pub const PROBE_SPEC_SCHEMA: &str = "taintlock.box-probe-spec.v1";
pub const PROBE_SCHEMA: &str = "taintlock.box-probe.v1";
/// Checks of one trial: that the probe answers at all, and those of `ProbeSpec::checks`.
pub const PROBE_CHECKS: usize = 15;
pub const TRIAL_LIMIT: Duration = Duration::from_secs(30);

const NOT_STARTED: &str = "the outer box did not start";
const STATUS_VERSION: &str = "vendor_status_version";

/// What the probe is told. The supervisor derives from the same text what it must answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeSpec {
    pub schema: String,
    pub nonce: String,
    /// A port of the host's loopback that is open during the trial.
    pub host_port: u16,
    pub workspace: PathBuf,
    pub tmpdir: PathBuf,
    pub home: PathBuf,
    pub box_dir: PathBuf,
    /// Everything that is bound for the session, which may lie below an empty directory.
    pub mounts: Vec<PathBuf>,
    pub masks: Vec<PathBuf>,
    pub taintlock: PathBuf,
    pub bwrap: PathBuf,
    pub socat: PathBuf,
    pub vendor: PathBuf,
    pub settings: PathBuf,
}

/// One thing the probe looks at, what it must see, and what it means if it does not.
pub struct ProbeCheck {
    pub name: &'static str,
    pub expected: Value,
    pub refusal: &'static str,
}

impl ProbeSpec {
    /// The checks in their order. The loopback of the host comes before the routes, so that a box
    /// without a network namespace of its own never sends anything to another host.
    pub fn checks(&self) -> Vec<ProbeCheck> {
        let check = |name, expected, refusal| ProbeCheck {
            name,
            expected,
            refusal,
        };
        vec![
            check(
                "nested_box",
                json!("inner-started"),
                "a nested bubblewrap cannot start inside the box",
            ),
            check(
                "nested_namespaces",
                json!("inner-ok"),
                "the nested box has no mount or network namespace of its own",
            ),
            check(
                "host_loopback",
                json!("ECONNREFUSED"),
                "the box shares the host's loopback",
            ),
            check(
                "routes",
                json!(["ENETUNREACH", "ENETUNREACH", "ENETUNREACH"]),
                "the box has a network route",
            ),
            check(
                "read_only",
                json!(["EROFS", "EROFS", "EROFS", "EROFS"]),
                "a path outside the workspace is writable",
            ),
            check(
                "read_write",
                json!(["written", "written"]),
                "the workspace is not writable in the box",
            ),
            check(
                "home",
                json!([]),
                "the home directory is not empty in the box",
            ),
            check("run_and_var", json!([]), "/run is not empty in the box"),
            check(
                "masks",
                json!(vec!["EACCES"; self.masks.len()]),
                "a denied path is readable in the box",
            ),
            check(
                "agent_door",
                json!(trial_line(&self.nonce)),
                "the agent door cannot be reached from the box",
            ),
            check(
                "shell_door",
                json!(403),
                "the shell door cannot be reached from the box",
            ),
            check(
                "socks_stub",
                json!([5, 255]),
                "the SOCKS stub cannot be reached from the box",
            ),
            check(
                "tools",
                json!([self.bwrap, self.socat]),
                "the box finds another bwrap or socat",
            ),
            check(
                "vendor_status",
                json!({
                    "supported": true, "enabled": true, "strictMode": true,
                    "unavailableReason": null,
                }),
                "Claude Code does not report a strict, working sandbox",
            ),
        ]
    }

    /// Compare a whole answer, field by field. Returns the version of the vendor's report, which is
    /// recorded and not compared.
    pub fn judge(&self, answer: &[u8]) -> std::result::Result<Option<u64>, &'static str> {
        let line = answer.strip_suffix(b"\n").filter(|a| !a.contains(&b'\n'));
        let parsed = line.and_then(|line| parse_strict_object(line).ok());
        let mut answer = parsed.ok_or(NOT_STARTED)?;
        if answer.remove("schema") != Some(json!(PROBE_SCHEMA)) {
            return Err(NOT_STARTED);
        }
        for check in self.checks() {
            if answer.remove(check.name) != Some(check.expected) {
                return Err(check.refusal);
            }
        }
        let version = answer.remove(STATUS_VERSION);
        if !answer.is_empty() {
            return Err(NOT_STARTED);
        }
        Ok(version.and_then(|version| version.as_u64()))
    }
}

/// What the agent door of a trial leads to.
fn trial_line(nonce: &str) -> String {
    format!("taintlock-trial {nonce}")
}

/// One start of the box of a session with a probe in place of the command. It does not show that the
/// vendor runs any particular shell call in its sandbox.
pub struct Trial<'a> {
    pub spec: &'a BoxSpec,
    pub tools: &'a ComposeTools,
    pub cfg: &'a Config,
    pub vendor: &'a Path,
    /// The pinned settings of the vendor.
    pub settings: &'a Path,
    /// The whole environment of the command.
    pub env: &'a [(String, String)],
    pub limit: Duration,
    #[doc(hidden)]
    pub skip_shell_door: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrialReport {
    pub passed: usize,
    pub vendor_status_version: Option<u64>,
}

impl Trial<'_> {
    pub async fn run(self) -> Result<TrialReport> {
        let nonce = mint_random_hex_token(8)?;
        let line = trial_line(&nonce) + "\n";
        let target = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(TaintLockError::io_no_path)?;
        let port = target
            .local_addr()
            .map_err(TaintLockError::io_no_path)?
            .port();
        let answering = tokio::spawn(async move {
            while let Ok((mut link, _)) = target.accept().await {
                let _ = link.write_all(line.as_bytes()).await;
            }
        });
        let doors = self.open_doors(port);
        let outcome = match &doors {
            Ok(_) => self.probe(&nonce, port).await,
            Err(_) => Err(refuse("the doors of the box could not be opened")),
        };
        for door in doors.into_iter().flatten() {
            door.shutdown().await;
        }
        answering.abort();
        outcome
    }

    /// Doors that serve this trial only. They know no host and record nothing.
    fn open_doors(&self, agent_port: u16) -> Result<Vec<DoorHandle>> {
        let dir = self.spec.session.join("box");
        let engine = Arc::new(TaintEngine::new(self.cfg)?);
        let records = DoorRecords {
            audit: None,
            engine: Some(Arc::clone(&engine)),
            session_id: String::new(),
            counts: Arc::default(),
        };
        let mut doors = vec![
            start_agent_bridge(&dir.join(AGENT_SOCKET), agent_port)?,
            start_socks_stub(&dir.join(SOCKS_SOCKET), records.clone())?,
        ];
        if !self.skip_shell_door {
            let door = ShellDoor {
                engine,
                gate: Arc::new(NonInteractiveDenyGate),
                records,
                hosts: BTreeSet::new(),
                agent_port,
            };
            doors.push(start_shell_door(&dir.join(SHELL_SOCKET), door)?);
        }
        Ok(doors)
    }

    async fn probe(&self, nonce: &str, host_port: u16) -> Result<TrialReport> {
        let probe = self.spec.probe(self, nonce, host_port);
        let path = self.spec.session.join("box/probe.json");
        let _ = fs::remove_file(&path);
        write_new(&path, &encode(&probe)?, 0o400)?;
        let command = [
            self.spec.taintlock.to_string_lossy().into_owned(),
            "__box-probe".to_string(),
            "--spec".to_string(),
            path.to_string_lossy().into_owned(),
        ];
        let mut launch = Command::new(&self.spec.bwrap);
        launch
            .args(self.spec.argv(&command))
            .env_clear()
            .envs(self.env.iter().cloned())
            .current_dir(&self.spec.workspace);
        let limit = self.limit;
        let began = Instant::now();
        let ran = tokio::task::spawn_blocking(move || run_limited(&mut launch, limit)).await;
        let failed = |why: &str| refuse(format!("the bubblewrap trial failed: {why}"));
        let answer = match ran.ok().flatten() {
            Some(ran) if ran.status.success() => ran.stdout,
            None if began.elapsed() >= limit => {
                let seconds = limit.as_secs();
                return Err(failed(&format!("it did not end within {seconds} seconds")));
            }
            _ => Vec::new(),
        };
        match probe.judge(&answer) {
            Ok(vendor_status_version) => Ok(TrialReport {
                passed: PROBE_CHECKS,
                vendor_status_version,
            }),
            Err(NOT_STARTED) if apparmor_restricts() => Err(failed(&format!(
                "{NOT_STARTED}; AppArmor restricts user namespaces on this host, so bubblewrap \
                 needs a profile that allows them for its path"
            ))),
            Err(why) => Err(failed(why)),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The session
// ---------------------------------------------------------------------------------------------

/// How the programs of a session are confined.
#[derive(Debug, Clone)]
pub(crate) enum Confinement {
    /// Seatbelt or Landlock, with the caller's environment.
    Platform,
    /// The namespace box, with an environment made from nothing.
    ComposeBwrap(Box<BoxSpec>),
}

impl Confinement {
    pub(crate) fn prepare(
        &self,
        spec: &SandboxSpec,
        session_dir: &Path,
        command: &[String],
        taintlock_bin: Option<&Path>,
    ) -> Result<PreparedSandboxCommand> {
        match self {
            Self::Platform => prepare_sandboxed_command(spec, session_dir, command, taintlock_bin),
            Self::ComposeBwrap(spec) => Ok(PreparedSandboxCommand {
                program: spec.bwrap.to_string_lossy().into_owned(),
                args: spec.argv(command),
            }),
        }
    }

    pub(crate) fn clears_env(&self) -> bool {
        matches!(self, Self::ComposeBwrap(_))
    }
}

/// Empty files that the vendor's sandbox puts into the workspace while a shell call runs, so that
/// nothing else can appear there. It takes them away again, unless it is killed before that.
const PLACEHOLDERS: [&str; 13] = [
    ".bash_profile",
    ".bashrc",
    ".gitconfig",
    ".gitmodules",
    ".idea",
    ".mcp.json",
    ".profile",
    ".ripgreprc",
    ".vscode",
    ".zprofile",
    ".zshrc",
    ".git/config",
    ".git/config.lock",
];

/// Whether a path is what the vendor leaves behind and nothing else: an empty read-only file.
/// `None` if there is nothing.
fn is_placeholder(path: &Path) -> Option<bool> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return None,
        Err(_) => return Some(false),
    };
    let mode = meta.mode() & 0o7777;
    Some(meta.is_file() && meta.len() == 0 && mode == 0o444 && meta.nlink() == 1)
}

/// The placeholders of one session, and those that a killed session left before it.
struct Placeholders {
    workspace: PathBuf,
    /// Names that were in use before the command started.
    in_use: BTreeSet<&'static str>,
}

impl Placeholders {
    fn before(workspace: &Path) -> Self {
        let used = |name: &&str| is_placeholder(&workspace.join(name)) == Some(false);
        Self {
            workspace: workspace.to_path_buf(),
            in_use: PLACEHOLDERS.into_iter().filter(used).collect(),
        }
    }

    /// Remove what is certainly one. Returns their number, and the names of the rest that appeared.
    fn clean(&self) -> (usize, Vec<&'static str>) {
        let (mut removed, mut left) = (0, Vec::new());
        for name in PLACEHOLDERS {
            let path = self.workspace.join(name);
            match is_placeholder(&path) {
                Some(true) if fs::remove_file(&path).is_ok() => removed += 1,
                Some(_) if !self.in_use.contains(name) => left.push(name),
                _ => {}
            }
        }
        (removed, left)
    }
}

/// What compose mode adds to a session, from the checks before it to the record of its end.
/// Dropping it closes the doors and takes everything away that it created.
pub(crate) struct ComposeSession {
    pub spec: BoxSpec,
    tools: ComposeTools,
    trial: TrialReport,
    settings_sha256: String,
    shell_hosts: Vec<String>,
    counts: Arc<DoorCounts>,
    doors: Vec<DoorHandle>,
    placeholders: Option<Placeholders>,
    project_created: bool,
    project: ProjectDir,
    _dir: BoxDir,
}

/// The parts of a session that its box is made from.
pub(crate) struct SessionParts<'a> {
    pub cfg: &'a Config,
    pub base_dir: &'a Path,
    pub home: &'a Path,
    pub workspace: &'a Path,
    /// Canonical, like every path a box is made from.
    pub session: &'a Path,
    pub ca_pem: &'a Path,
    pub guard: &'a HookGuard,
    pub tools: ComposeTools,
}

impl ComposeSession {
    /// The tools a session needs, before anything is made for it.
    pub(crate) fn check_host(options: &ComposeOptions, tmpdir: &Path) -> Result<ComposeTools> {
        check_tmpdir(tmpdir)?;
        match &options.tools {
            Some(named) => named.pinned(),
            None => ComposeTools::locate(),
        }
    }

    /// Build the box and try it out. `env` is the environment of the command, to which the box adds
    /// what it needs.
    pub(crate) async fn prepare(
        parts: SessionParts<'_>,
        env: &mut Vec<(String, String)>,
    ) -> Result<Self> {
        let SessionParts { cfg, guard, .. } = parts;
        let manifest = guard.manifest();
        let vendor = manifest.vendor_bin.as_ref();
        let vendor = vendor.ok_or_else(|| refuse("starts only the pinned Claude Code binary"))?;
        let dir = BoxDir::create(parts.session)?;
        let project = ProjectDir::ensure(parts.workspace)?;
        let mut files = guard.readable_files();
        files.push(parts.ca_pem.to_path_buf());
        let spec = BoxSpec::build(&BoxRequest {
            cfg,
            base_dir: parts.base_dir,
            home: parts.home,
            workspace: parts.workspace,
            session: parts.session,
            tools: &parts.tools,
            taintlock_bin: &manifest.taintlock_bin,
            vendor_bin: &vendor.path,
            files: &files,
        })?;
        let path = std::env::var_os("PATH").unwrap_or_default();
        env.push(("PATH".to_string(), box_path(&path, &spec, &parts.tools)?));
        let trial = Trial {
            spec: &spec,
            tools: &parts.tools,
            cfg,
            vendor: &vendor.path,
            settings: &manifest.config_path,
            env,
            limit: TRIAL_LIMIT,
            skip_shell_door: false,
        }
        .run()
        .await?;
        Ok(Self {
            trial,
            tools: parts.tools,
            settings_sha256: manifest.config_sha256.clone(),
            shell_hosts: cfg.egress.shell_hosts.clone(),
            counts: Arc::default(),
            doors: Vec::new(),
            placeholders: None,
            project_created: project.created(),
            project,
            spec,
            _dir: dir,
        })
    }

    /// Open the doors of the session itself.
    pub(crate) fn open_doors(
        &mut self,
        engine: &Arc<TaintEngine>,
        gate: &Arc<dyn ApprovalGate>,
        audit: &Arc<Mutex<AuditLogger>>,
        session_id: &str,
        agent_port: u16,
    ) -> Result<()> {
        let dir = self.spec.session.join("box");
        let records = DoorRecords {
            audit: Some(Arc::clone(audit)),
            engine: Some(Arc::clone(engine)),
            session_id: session_id.to_string(),
            counts: Arc::clone(&self.counts),
        };
        let door = ShellDoor {
            engine: Arc::clone(engine),
            gate: Arc::clone(gate),
            records: records.clone(),
            hosts: self.shell_hosts.iter().cloned().collect(),
            agent_port,
        };
        self.doors = vec![
            start_agent_bridge(&dir.join(AGENT_SOCKET), agent_port)?,
            start_shell_door(&dir.join(SHELL_SOCKET), door)?,
            start_socks_stub(&dir.join(SOCKS_SOCKET), records)?,
        ];
        Ok(())
    }

    pub(crate) async fn close_doors(&mut self) {
        for door in self.doors.drain(..) {
            door.shutdown().await;
        }
    }

    /// The last thing before the command starts.
    pub(crate) fn about_to_start(&mut self) {
        self.placeholders = Some(Placeholders::before(&self.spec.workspace));
    }

    /// What `session_start` says about the box.
    pub(crate) fn start_details(&self) -> Value {
        let spec = &self.spec;
        json!({
            "bwrap": self.tools.bwrap,
            "socat": self.tools.socat,
            "box_ports": {
                "agent": BOX_AGENT_PORT, "shell": BOX_SHELL_PORT, "socks": BOX_SOCKS_PORT,
            },
            "shell_hosts": self.shell_hosts,
            "read_only_binds": spec.read_only.len(),
            "masks": spec.masks.len(),
            "write_protected": spec.write_protected.len(),
            "unprotected_missing": spec.unprotected_missing,
            "tmpdir_bytes": spec.tmpdir().as_os_str().len(),
            "project_dir_created": self.project_created,
            "trial": {
                "schema": PROBE_SCHEMA, "passed": self.trial.passed,
                "vendor_status_version": self.trial.vendor_status_version,
            },
            "vendor_settings": {
                "strict": true, "skill_shell": "off", "config_sha256": self.settings_sha256,
            },
        })
    }

    /// Clean the workspace after the command is gone, and say for `session_end` what was done.
    pub(crate) fn finish(&mut self) -> Value {
        let placeholders = self.placeholders.take();
        let (removed, left) = placeholders.map_or((0, Vec::new()), |names| names.clean());
        json!({
            "tunnels_allowed": self.counts.allowed.load(Ordering::SeqCst),
            "tunnels_refused": self.counts.refused.load(Ordering::SeqCst),
            "socks_refused": self.counts.socks.load(Ordering::SeqCst),
            "stubs_removed": removed,
            "stubs_left": left,
            "project_dir_removed": self.project.remove(),
        })
    }
}

impl Drop for ComposeSession {
    fn drop(&mut self) {
        // Without a record of the end, for example because the log is gone.
        if let Some(placeholders) = self.placeholders.take() {
            placeholders.clean();
        }
    }
}

fn apparmor_restricts() -> bool {
    fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        .is_ok_and(|text| text.trim() == "1")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_linux_is_supported_and_macos_is_named() {
        ComposePlan::platform("linux").unwrap();
        for os in ["macos", "windows", "freebsd"] {
            let refused = ComposePlan::platform(os).unwrap_err().to_string();
            assert!(refused.contains("macOS is UNVERIFIED and refused"), "{os}");
            assert!(refused.ends_with("; the command was not started"), "{os}");
        }
    }

    #[test]
    fn the_flag_and_the_policy_decide_the_mode() {
        use SandboxMode::{ComposeBwrap, Default};
        for (flag, policy, compose) in [
            (None, Default, false),
            (None, ComposeBwrap, true),
            (Some(ComposeBwrap), Default, true),
            (Some(ComposeBwrap), ComposeBwrap, true),
            (Some(Default), Default, false),
        ] {
            let chosen = requested(flag, policy).unwrap();
            assert_eq!(chosen.is_some(), compose, "{flag:?} {policy:?}");
        }
        let refused = requested(Some(Default), ComposeBwrap).unwrap_err();
        assert!(refused.to_string().contains("would turn it off"));
    }

    #[test]
    fn a_plan_names_the_first_thing_that_is_missing() {
        use HookLaunch::{ArbitraryCommand, PinnedVendor};
        let pinned = Some((HookVendor::Claude, PinnedVendor));
        ComposePlan::check(pinned, false).unwrap();
        for (hooks, shims, why) in [
            (None, false, "needs --require-hooks claude"),
            (
                Some((HookVendor::Codex, PinnedVendor)),
                false,
                "not available for Codex",
            ),
            (
                Some((HookVendor::Claude, ArbitraryCommand)),
                false,
                "starts only the pinned",
            ),
            (pinned, true, "replaces the shims"),
        ] {
            let refused = ComposePlan::check(hooks, shims).unwrap_err().to_string();
            assert!(
                refused.starts_with("sandbox error: compose mode: "),
                "{refused}"
            );
            assert!(refused.contains(why), "{refused}");
        }
    }

    // --- the box ---

    use std::os::unix::fs::PermissionsExt;

    /// A workspace, a home, a session directory and the files a box needs.
    struct Fixture {
        _dir: tempfile::TempDir,
        root: PathBuf,
        cfg: Config,
        tools: ComposeTools,
        files: Vec<PathBuf>,
    }

    fn policy(extra_reads: &[&str]) -> Config {
        let yaml = Config::starter_yaml(AuthMode::OauthCompat);
        let mut cfg = Config::from_yaml_str(&yaml).unwrap();
        cfg.sandbox.compose_read_paths = extra_reads.iter().map(|p| p.to_string()).collect();
        cfg
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let root = fs::canonicalize(dir.path()).unwrap();
            for path in [
                "ws/.claude",
                "ws/.git/hooks",
                "home/.claude",
                "home/.ssh",
                "home/.config/gh",
                "sess/tmp",
                "sess/box",
                "tools",
                "bin",
            ] {
                fs::create_dir_all(root.join(path)).unwrap();
            }
            for path in ["ws/.env", "taintlock", "claude", "sess/session-ca.pem"] {
                fs::write(root.join(path), "x").unwrap();
            }
            for path in ["tools/bwrap", "tools/socat"] {
                fs::write(root.join(path), "#!/bin/sh\n").unwrap();
                fs::set_permissions(root.join(path), fs::Permissions::from_mode(0o755)).unwrap();
            }
            let tools = root.join("tools").to_string_lossy().into_owned();
            Self {
                cfg: policy(&[&tools]),
                tools: ComposeTools::unchecked(root.join("tools/bwrap"), root.join("tools/socat")),
                files: ["taintlock", "claude", "sess/session-ca.pem"]
                    .map(|f| root.join(f))
                    .into(),
                _dir: dir,
                root,
            }
        }

        fn path(&self, name: &str) -> PathBuf {
            self.root.join(name)
        }

        fn build_with(&self, home: &str, workspace: &str, session: &str) -> Result<BoxSpec> {
            BoxSpec::build(&BoxRequest {
                cfg: &self.cfg,
                base_dir: &self.root,
                home: &self.path(home),
                workspace: &self.path(workspace),
                session: &self.path(session),
                tools: &self.tools,
                taintlock_bin: &self.path("taintlock"),
                vendor_bin: &self.path("claude"),
                files: &self.files,
            })
        }

        fn build(&self) -> Result<BoxSpec> {
            self.build_with("home", "ws", "sess")
        }

        fn refused(&self, why: &str) {
            let told = self.build().unwrap_err().to_string();
            assert!(
                told.contains("compose mode: ") && told.contains(why),
                "{told}"
            );
        }
    }

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| arg.to_string()).collect()
    }

    #[test]
    fn the_argv_is_exactly_the_table() {
        let spec = BoxSpec {
            bwrap: "/usr/bin/bwrap".into(),
            taintlock: "/opt/tl/taintlock".into(),
            system: vec![
                ("/usr".into(), None),
                ("/etc".into(), None),
                ("/bin".into(), Some("usr/bin".into())),
                ("/lib64".into(), None),
            ],
            home: "/home/u".into(),
            workspace: "/home/u/proj".into(),
            session: "/tmp/s".into(),
            read_only: vec!["/home/u/.claude".into(), "/opt/tl/taintlock".into()],
            masks: vec![
                ("/home/u/proj/.env".into(), false),
                ("/home/u/proj/keys".into(), true),
            ],
            write_protected: vec!["/home/u/proj/.git/hooks".into()],
            unprotected_missing: 3,
        };
        let expected = "--unshare-user --unshare-net --unshare-pid --unshare-ipc --unshare-uts \
             --unshare-cgroup-try --die-with-parent \
             --ro-bind /usr /usr --ro-bind /etc /etc --symlink usr/bin /bin --ro-bind /lib64 /lib64 \
             --proc /proc --dev /dev --tmpfs /tmp --dir /run --dir /var \
             --perms 0700 --tmpfs /home/u \
             --ro-bind /home/u/.claude /home/u/.claude \
             --ro-bind /opt/tl/taintlock /opt/tl/taintlock \
             --ro-bind /tmp/s/box /tmp/s/box \
             --bind /home/u/proj /home/u/proj --bind /tmp/s/tmp /tmp/s/tmp \
             --ro-bind /home/u/proj/.claude /home/u/proj/.claude \
             --ro-bind /tmp/s/box/denied /home/u/proj/.env \
             --ro-bind /tmp/s/box/denied.d /home/u/proj/keys \
             --ro-bind /home/u/proj/.git/hooks /home/u/proj/.git/hooks \
             --remount-ro / --chdir /home/u/proj \
             -- /opt/tl/taintlock __box-init --spec /tmp/s/box/init.json -- claude --settings x";
        let expected: Vec<_> = expected.split_whitespace().map(str::to_string).collect();
        let command = strings(&["claude", "--settings", "x"]);
        assert_eq!(spec.argv(&command), expected);
    }

    #[test]
    fn no_argv_binds_root_run_var_or_home() {
        let mut f = Fixture::new();
        for extra in [&[][..], &["/usr/share"], &["/usr/share", "~/.config"]] {
            f.cfg = policy(&[extra, &[f.path("tools").to_str().unwrap()]].concat());
            let argv = f.build().unwrap().argv(&strings(&["true"]));
            for never in [
                "/", "/run", "/var", "/home", "/srv", "/sys", "/mnt", "/media",
            ]
            .map(PathBuf::from)
            .into_iter()
            .chain([f.path("home"), f.root.clone(), f.path("sess")])
            {
                let bound = argv.windows(3).any(|three| {
                    three[0].ends_with("bind") && three[1..].iter().any(|p| Path::new(p) == never)
                });
                assert!(!bound, "{} in {argv:?}", never.display());
            }
            for never in [
                "--new-session",
                "--disable-userns",
                "--dev-bind",
                "--share-net",
            ] {
                assert!(!argv.iter().any(|arg| arg == never), "{never}");
            }
        }
    }

    #[test]
    fn masks_come_last_and_only_for_paths_that_exist() {
        let mut f = Fixture::new();
        f.cfg.sandbox.deny_read = strings(&["~/.ssh", ".env", "missing.env", "keys", "keys/inner"]);
        f.cfg.sandbox.deny_write = strings(&[".git/hooks", "none", "keys/inner", "~/.bashrc"]);
        // `~/.config` is bound, so what is sensitive below it has to be masked.
        f.cfg.sandbox.compose_read_paths.push("~/.config".into());
        fs::create_dir_all(f.path("ws/keys/inner")).unwrap();
        let spec = f.build().unwrap();
        let mask = |name: &str, dir: bool| (f.path(name), dir);
        assert_eq!(
            spec.masks,
            [
                mask("home/.config/gh", true),
                mask("ws/.env", false),
                mask("ws/keys", true),
            ]
        );
        assert_eq!(spec.write_protected, [f.path("ws/.git/hooks")]);
        // `missing.env`, `none`, and `~/.config/gcloud`, which `~/.config` would show.
        assert_eq!(spec.unprotected_missing, 3);
        // The login directory is granted on purpose, so it is bound and not masked.
        assert!(spec.read_only.contains(&f.path("home/.claude")));
        let argv = spec.argv(&strings(&["true"]));
        let at = |arg: &str| argv.iter().rposition(|a| a == arg).unwrap();
        let last_bind = at(f.path("sess/tmp").to_str().unwrap());
        let first_mask = argv.iter().position(|a| a.ends_with("/box/denied.d"));
        assert!(last_bind < first_mask.unwrap());
        assert!(at("--ro-bind") < at("--remount-ro"));
    }

    #[test]
    fn a_mount_table_that_would_undo_itself_is_refused() {
        // The workspace must not cover the home, and must not hold the session directory.
        let f = Fixture::new();
        fs::create_dir_all(f.path("ws/home")).unwrap();
        fs::create_dir_all(f.path("ws/sess/tmp")).unwrap();
        fs::create_dir_all(f.path("ws/.claude")).unwrap();
        fs::create_dir_all(f.path("sess/ws/.claude")).unwrap();
        for (home, ws, sess, why) in [
            (
                "ws/home",
                "ws",
                "sess",
                "the home directory is inside the workspace",
            ),
            (
                "ws",
                "ws",
                "sess",
                "the home directory is inside the workspace",
            ),
            (
                "home",
                "ws",
                "ws/sess",
                "the session directory and the workspace",
            ),
            (
                "home",
                "sess/ws",
                "sess",
                "the session directory and the workspace",
            ),
        ] {
            let told = f.build_with(home, ws, sess).unwrap_err().to_string();
            assert!(told.contains(why), "{told}");
        }

        let mut f = Fixture::new();
        let base = f.cfg.clone();
        for (extra, why) in [
            (f.root.clone(), "would cover or be covered"),
            (f.path("ws"), "would cover or be covered"),
            (f.path("ws/.git"), "would cover or be covered"),
            (f.path("home"), "would cover or be covered"),
            (f.path("sess"), "would cover or be covered"),
            (f.path("sess/tmp"), "would cover or be covered"),
            ("/proc/sys".into(), "would cover or be covered"),
            ("/run".into(), "would cover or be covered"),
            (f.path("nowhere"), "does not exist"),
            // Named by its absolute path, so the policy could not know that it is one of those.
            (f.path("home/.ssh"), "holds credentials"),
        ] {
            f.cfg = base.clone();
            let extra = extra.to_string_lossy().into_owned();
            f.cfg.sandbox.compose_read_paths.push(extra);
            f.refused(why);
        }

        // Nothing but a plain directory of this user can be bound as the project directory.
        let f = Fixture::new();
        fs::remove_dir(f.path("ws/.claude")).unwrap();
        let why = "is not a plain directory of this user";
        f.refused(why);
        fs::write(f.path("ws/.claude"), "").unwrap();
        f.refused(why);
        fs::remove_file(f.path("ws/.claude")).unwrap();
        std::os::unix::fs::symlink(f.path("home/.claude"), f.path("ws/.claude")).unwrap();
        f.refused(why);

        // Programs that the box does not show.
        let mut f = Fixture::new();
        f.cfg = policy(&[]);
        f.refused("is not visible in the box");
        let mut f = Fixture::new();
        f.files.retain(|file| !file.ends_with("claude"));
        f.refused("is not visible in the box");

        let f = Fixture::new();
        let long = "s".repeat(100);
        fs::create_dir_all(f.path(&long).join("tmp")).unwrap();
        let told = f.build_with("home", "ws", &long).unwrap_err().to_string();
        assert!(told.contains("cannot hold the box sockets"), "{told}");
    }

    #[test]
    fn box_path_drops_writable_relative_and_missing_entries() {
        let f = Fixture::new();
        let spec = f.build().unwrap();
        for dir in ["ws/bin", "home/bin", "sess/tmp/bin"] {
            fs::create_dir_all(f.path(dir)).unwrap();
        }
        let tools = f.path("tools");
        let entries = [
            PathBuf::new(),
            "relative".into(),
            f.path("ws/bin"),
            f.path("ws"),
            f.path("home/bin"),
            f.path("sess/tmp/bin"),
            // It exists, but not in the box.
            f.path("bin"),
            "/usr/does-not-exist".into(),
            tools.clone(),
            "/tmp".into(),
            "/usr/bin".into(),
            "/bin".into(),
        ];
        let path = std::env::join_paths(entries).unwrap();
        let shown = box_path(&path, &spec, &f.tools).unwrap();
        let mut kept: Vec<_> = std::env::split_paths(&shown).collect();
        let bin = fs::canonicalize("/bin").unwrap();
        kept.dedup();
        let mut expected = vec![tools, fs::canonicalize("/usr/bin").unwrap(), bin];
        expected.dedup();
        assert_eq!(kept, expected);
    }

    #[test]
    fn box_path_refuses_when_another_bwrap_comes_first() {
        let mut f = Fixture::new();
        let other = f.path("bin");
        let [first, second] = [&other, &f.path("tools")].map(|p| p.to_string_lossy().into_owned());
        f.cfg = policy(&[&first, &second]);
        let spec = f.build().unwrap();
        let path = format!("{first}:{second}");
        box_path(path.as_ref(), &spec, &f.tools).unwrap();
        for name in ["bwrap", "socat"] {
            // A file that cannot be run does not count, as in any lookup.
            fs::write(other.join(name), "").unwrap();
            box_path(path.as_ref(), &spec, &f.tools).unwrap();
            fs::set_permissions(other.join(name), fs::Permissions::from_mode(0o755)).unwrap();
            let told = box_path(path.as_ref(), &spec, &f.tools).unwrap_err();
            let why = "PATH inside the box would find another bwrap or socat";
            assert!(told.to_string().contains(why), "{told}");
            fs::remove_file(other.join(name)).unwrap();
        }
        box_path(first.as_ref(), &spec, &f.tools).unwrap_err();
        box_path("".as_ref(), &spec, &f.tools).unwrap_err();
    }

    #[test]
    fn the_environment_is_built_from_nothing() {
        let given = [
            ("TERM", "xterm"),
            ("LANG", "C.UTF-8"),
            ("USER", "fixture"),
            ("TL_FAKE_ONLY_x", "1"),
            ("LD_PRELOAD", "/x.so"),
            ("SSH_AUTH_SOCK", "/run/agent"),
            ("AWS_SECRET_ACCESS_KEY", "TL_FAKE_ONLY"),
            ("NODE_OPTIONS", "--require x"),
            ("PATH", "/usr/bin"),
            ("HOME", "/home/u"),
            ("HTTPS_PROXY", "http://elsewhere"),
        ];
        let given = given.map(|(name, value)| (name.into(), value.into()));
        let kept = kept_env(given);
        let names: Vec<_> = kept.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["TERM", "LANG", "USER"]);
    }

    #[test]
    fn the_tmpdir_rule_counts_bytes() {
        let of = |len: usize| PathBuf::from(format!("/{}", "a".repeat(len - 1)));
        check_tmpdir(&of(72)).unwrap();
        let told = check_tmpdir(&of(73)).unwrap_err().to_string();
        assert!(told.contains("longer than 72 bytes"), "{told}");
        assert!(told.contains("set TMPDIR to a shorter private directory"));
        let wide = PathBuf::from(format!("/{}", "ä".repeat(36)));
        assert!(wide.to_string_lossy().chars().count() < 72);
        check_tmpdir(&wide).unwrap_err();
    }

    fn probe() -> ProbeSpec {
        ProbeSpec {
            schema: PROBE_SPEC_SCHEMA.into(),
            nonce: "0123456789abcdef".into(),
            host_port: 40000,
            workspace: "/w".into(),
            tmpdir: "/s/tmp".into(),
            home: "/h".into(),
            box_dir: "/s/box".into(),
            mounts: vec!["/w".into()],
            masks: vec!["/w/.env".into(), "/w/keys".into()],
            taintlock: "/opt/taintlock".into(),
            bwrap: "/usr/bin/bwrap".into(),
            socat: "/usr/bin/socat1".into(),
            vendor: "/opt/claude".into(),
            settings: "/opt/settings.json".into(),
        }
    }

    #[test]
    fn the_probe_answer_must_match_in_every_field() {
        let probe = probe();
        let mut good = serde_json::Map::new();
        good.insert("schema".into(), json!(PROBE_SCHEMA));
        let checks = probe.checks();
        assert_eq!(checks.len() + 1, PROBE_CHECKS);
        for check in &checks {
            good.insert(check.name.into(), check.expected.clone());
        }
        good.insert("vendor_status_version".into(), json!(3));
        let line = |answer: &serde_json::Map<String, Value>| {
            format!("{}\n", serde_json::to_string(answer).unwrap()).into_bytes()
        };
        assert_eq!(probe.judge(&line(&good)), Ok(Some(3)));
        good.insert("vendor_status_version".into(), Value::Null);
        assert_eq!(probe.judge(&line(&good)), Ok(None));

        let texts = [
            "a nested bubblewrap cannot start inside the box",
            "the nested box has no mount or network namespace of its own",
            "the box shares the host's loopback",
            "the box has a network route",
            "a path outside the workspace is writable",
            "the workspace is not writable in the box",
            "the home directory is not empty in the box",
            "/run is not empty in the box",
            "a denied path is readable in the box",
            "the agent door cannot be reached from the box",
            "the shell door cannot be reached from the box",
            "the SOCKS stub cannot be reached from the box",
            "the box finds another bwrap or socat",
            "Claude Code does not report a strict, working sandbox",
        ];
        for (check, text) in checks.iter().zip(texts) {
            for wrong in [
                Some(json!("ok")),
                Some(Value::Null),
                Some(json!(true)),
                None,
            ] {
                let mut answer = good.clone();
                answer.remove(check.name);
                if let Some(wrong) = wrong {
                    answer.insert(check.name.into(), wrong);
                }
                assert_eq!(probe.judge(&line(&answer)), Err(text), "{}", check.name);
            }
        }
        // One of several observations is enough.
        for (name, wrong) in [
            ("routes", json!(["ENETUNREACH", "ENETUNREACH", "sent"])),
            ("read_only", json!(["EROFS", "EROFS", "EROFS", "written"])),
            ("masks", json!(["EACCES"])),
            (
                "vendor_status",
                json!({
                    "supported": true, "enabled": true, "strictMode": false,
                    "unavailableReason": null,
                }),
            ),
        ] {
            let mut answer = good.clone();
            assert!(answer.insert(name.into(), wrong).is_some(), "{name}");
            probe.judge(&line(&answer)).unwrap_err();
        }
        let not_started = Err("the outer box did not start");
        let mut answer = good.clone();
        answer.insert("extra".into(), json!(1));
        assert_eq!(probe.judge(&line(&answer)), not_started);
        let mut answer = good.clone();
        answer.insert("schema".into(), json!("taintlock.box-probe.v2"));
        assert_eq!(probe.judge(&line(&answer)), not_started);
        let twice = [line(&good), line(&good)].concat();
        let cut = &line(&good)[..40];
        for other in [&twice[..], cut, b"", b"not json\n", b"[]\n"] {
            assert_eq!(probe.judge(other), not_started);
        }
    }

    // --- tools ---

    fn tool_dir(bwrap_says: &str, mode: u32) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        for (name, says) in [
            ("bwrap", bwrap_says),
            ("socat", "socat version 1.8.0.0 on x"),
        ] {
            fs::write(root.join(name), format!("#!/bin/sh\necho '{says}'\n")).unwrap();
            fs::set_permissions(root.join(name), fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::set_permissions(root.join("bwrap"), fs::Permissions::from_mode(mode)).unwrap();
        (dir, root)
    }

    #[test]
    fn only_a_recent_tool_that_nobody_else_can_change_is_used() {
        let me = nix::unistd::geteuid().as_raw();
        let (_keep, good) = tool_dir("bubblewrap 0.8.0", 0o755);
        let tools = ComposeTools::locate_in(&[&good], me).unwrap();
        assert_eq!(tools.bwrap.path, good.join("bwrap"));
        assert_eq!(
            (&*tools.bwrap.version, &*tools.socat.version),
            ("0.8.0", "1.8.0.0")
        );
        assert_eq!(tools.bwrap.sha256.len(), 64);

        let refused = |dir: &Path, owner: u32, why: &str| {
            let told = ComposeTools::locate_in(&[dir], owner)
                .unwrap_err()
                .to_string();
            assert!(
                told.contains("compose mode: ") && told.contains(why),
                "{told}"
            );
        };
        let not_root = "bwrap is not a root-owned file that only root can change";
        if me != 0 {
            refused(&good, 0, not_root);
        }
        for (says, mode, why) in [
            ("bubblewrap 0.9.0", 0o775, not_root),
            ("bubblewrap 0.9.0", 0o757, not_root),
            ("bubblewrap 0.9.0", 0o644, not_root),
            (
                "bubblewrap 0.9.0",
                0o4755,
                "a setuid bubblewrap is not supported",
            ),
            ("bubblewrap 0.7.0", 0o755, "bubblewrap is older than 0.8.0"),
            ("bubblewrap", 0o755, "bubblewrap is older than 0.8.0"),
            ("something 1.0.0", 0o755, "bubblewrap is older than 0.8.0"),
        ] {
            let (_keep, dir) = tool_dir(says, mode);
            refused(&dir, me, why);
        }
        // Anyone could put another file into this directory.
        let (_keep, dir) = tool_dir("bubblewrap 0.9.0", 0o755);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
        refused(&dir, me, not_root);
        let (_keep, dir) = tool_dir("bubblewrap 0.9.0", 0o755);
        fs::remove_file(dir.join("socat")).unwrap();
        refused(
            &dir,
            me,
            "socat was not found in /usr/bin, /bin or /usr/local/bin",
        );
        fs::remove_file(dir.join("bwrap")).unwrap();
        refused(
            &dir,
            me,
            "bubblewrap (bwrap) was not found in /usr/bin, /bin or /usr/local/bin",
        );

        // The same words for a tool that was named, which only tests do.
        let named = |name: &str| dir.join("nowhere").join(name);
        let named = ComposeTools::unchecked(named("bwrap"), named("socat"));
        let told = named.pinned().unwrap_err().to_string();
        assert!(told.contains("bubblewrap (bwrap) was not found"), "{told}");
    }

    #[test]
    fn a_project_directory_is_removed_only_if_it_was_created_and_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        let claude = dir.path().join(".claude");
        let mut made = ProjectDir::ensure(dir.path()).unwrap();
        assert!(made.created() && claude.is_dir());
        let mode = fs::metadata(&claude).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        assert!(made.remove() && !claude.exists());

        let mut made = ProjectDir::ensure(dir.path()).unwrap();
        fs::write(claude.join("kept"), "").unwrap();
        assert!(!made.remove() && claude.join("kept").exists());
        let mut found = ProjectDir::ensure(dir.path()).unwrap();
        fs::remove_file(claude.join("kept")).unwrap();
        assert!(!found.created() && !found.remove() && claude.exists());
        fs::remove_dir(&claude).unwrap();
        // A refusal before the session starts leaves nothing behind either.
        drop(ProjectDir::ensure(dir.path()).unwrap());
        assert!(!claude.exists());
    }
}
