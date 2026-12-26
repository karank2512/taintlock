//! Generated vendor hook configuration, and the checks `run --require-hooks` makes around a
//! session.
//!
//! What this establishes: before the command starts, the pinned files have the recorded digests,
//! register exactly the three expected handlers, are reached without symbolic links and are not
//! writable by other users, and no known settings layer adds or disables hooks. While the
//! command runs, the configuration is compared again several times a second, and everything is
//! compared once more after it ends.
//!
//! What it does not establish:
//! * Without root, the files belong to the same user as the command. The sandbox keeps the command
//!   from writing outside the workspace and the session directory, but Landlock does not restrict
//!   `chmod`, and any process outside the sandbox can replace the files. A change that is undone
//!   between two checks is not seen. Only another owner or a read-only mount closes that gap.
//! * The workspace is writable, so a settings file can appear there during a session. It is found
//!   at the next check, not prevented.
//! * A session start receipt shows that one hook ran. It does not show that later tools will be
//!   reported, and any descendant that inherits the session token could have sent it.
//! * Plugins, remotely managed settings and other hook sources outside the listed layers are not
//!   inspected.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{Result, TaintLockError};
use crate::hook_adapter::{parse_strict_object, HookEvent, SUBCOMMAND, VENDOR_TIMEOUT_SECS};
use crate::hook_policy::HookVendor;
use crate::lockfile::{lowercase_hex, sha256_hex};
use crate::sandbox::resolve_canonical_path;

pub const MANIFEST_SCHEMA: &str = "taintlock.hook-manifest.v1";
pub const MANIFEST_FILE: &str = "hook-manifest.json";
pub const DEFAULT_START_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CONFIG_BYTES: u64 = 2 * 1024 * 1024;

/// Settings files a vendor reads from a project. None may exist in the workspace, which the
/// command can write to.
const PROJECT_LAYERS: [&str; 4] = [
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".codex/hooks.json",
    ".codex/config.toml",
];

/// Arguments that turn hooks off, or that let a hook source skip review.
const BYPASS_FLAGS: [&str; 3] = ["--bare", "--safe-mode", "--dangerously-bypass-hook-trust"];

/// Variables removed from the command's environment. They switch hooks off, or make a shell or a
/// loader run other code before the adapter.
pub const REMOVED_ENV: [&str; 8] = [
    "CLAUDE_CODE_SIMPLE",
    "CLAUDE_CODE_SAFE_MODE",
    "BASH_ENV",
    "ENV",
    "LD_PRELOAD",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
];

fn hook_error(what: impl std::fmt::Display) -> TaintLockError {
    TaintLockError::Hook(what.to_string())
}

// ---------------------------------------------------------------------------------------------
// Configuration and manifest
// ---------------------------------------------------------------------------------------------

/// Digests of the files a session depends on. Keep it outside anything the command can write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookManifest {
    pub schema: String,
    pub vendor: HookVendor,
    pub taintlock_bin: PathBuf,
    pub taintlock_bin_sha256: String,
    pub config_path: PathBuf,
    pub config_sha256: String,
}

/// Where the vendor itself looks for administrator configuration.
pub fn managed_config_path(vendor: HookVendor, root: &Path) -> PathBuf {
    root.join(match vendor {
        HookVendor::Codex => "etc/codex/requirements.toml",
        HookVendor::Claude if cfg!(target_os = "macos") => {
            "Library/Application Support/ClaudeCode/managed-settings.json"
        }
        HookVendor::Claude => "etc/claude-code/managed-settings.json",
    })
}

/// Paths are written into a shell command string, so only characters that need no quoting in a
/// shell, in JSON or in TOML are accepted.
fn plain_path(path: &Path) -> Result<&str> {
    path.to_str()
        .filter(|p| {
            p.starts_with('/')
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/._+-".contains(&b))
        })
        .ok_or_else(|| {
            hook_error(
                "the taintlock binary path must be absolute and use only letters, digits and / . _ + -",
            )
        })
}

fn claude_hooks(bin: &str) -> Value {
    let groups = HookEvent::ALL.map(|event| {
        let handler = json!({
            "type": "command",
            "command": bin,
            "args": [SUBCOMMAND, "--vendor", "claude", "--event", event.as_str()],
            "timeout": VENDOR_TIMEOUT_SECS,
            "onFailure": "block",
        });
        // No matcher: every tool is reported.
        (event.as_str().to_string(), json!([{"hooks": [handler]}]))
    });
    Value::Object(Map::from_iter(groups))
}

/// The configuration that registers the adapter for every event it handles.
/// `managed` says that the file is the vendor's administrator configuration.
pub fn render_config(vendor: HookVendor, bin: &Path, managed: bool) -> Result<String> {
    let path = plain_path(bin)?;
    match vendor {
        HookVendor::Claude => {
            let mut root = json!({"disableAllHooks": false, "hooks": claude_hooks(path)});
            if managed {
                root["allowManagedHooksOnly"] = json!(true);
            }
            serde_json::to_string_pretty(&root)
                .map(|text| text + "\n")
                .map_err(|_| hook_error("could not encode the hook configuration"))
        }
        HookVendor::Codex => {
            let dir = bin.parent().map(plain_path).transpose()?.unwrap_or("/");
            let mut out = format!(
                "allow_managed_hooks_only = true\n\
                 allowed_web_search_modes = [\"disabled\"]\n\n\
                 [features]\nhooks = true\napps = false\nplugins = false\n\n\
                 [hooks]\nmanaged_dir = \"{dir}\"\n"
            );
            for event in HookEvent::ALL.map(HookEvent::as_str) {
                out.push_str(&format!(
                    "\n[[hooks.{event}]]\n[[hooks.{event}.hooks]]\ntype = \"command\"\n\
                     command = \"exec {path} {SUBCOMMAND} --vendor codex --event {event}\"\n\
                     timeout = {VENDOR_TIMEOUT_SECS}\nonFailure = \"block\"\n"
                ));
            }
            Ok(out)
        }
    }
}

/// Write the configuration and its manifest as new read-only files in `out_dir`.
/// `install_path` is where the configuration will be placed, if not there.
pub fn emit(
    vendor: HookVendor,
    bin: &Path,
    out_dir: &Path,
    install_path: Option<&Path>,
) -> Result<(PathBuf, HookManifest)> {
    let bin = fs::canonicalize(bin).map_err(|err| TaintLockError::io(bin, err))?;
    let out_dir = fs::canonicalize(out_dir).map_err(|err| TaintLockError::io(out_dir, err))?;
    let written = out_dir.join(match vendor {
        HookVendor::Claude => "claude-settings.json",
        HookVendor::Codex => "requirements.toml",
    });
    let config_path = install_path.unwrap_or(&written).to_path_buf();
    if !config_path.is_absolute() {
        return Err(hook_error("the install path must be absolute"));
    }
    let managed = config_path == managed_config_path(vendor, Path::new("/"));
    let config = render_config(vendor, &bin, managed)?;
    let manifest = HookManifest {
        schema: MANIFEST_SCHEMA.to_string(),
        vendor,
        taintlock_bin_sha256: digest(open_regular(&bin)?, &bin)?,
        taintlock_bin: bin,
        config_path,
        config_sha256: sha256_hex(config.as_bytes()),
    };
    let encoded = serde_json::to_string_pretty(&manifest)
        .map_err(|_| hook_error("could not encode the manifest"))?;
    let manifest_path = out_dir.join(MANIFEST_FILE);
    write_read_only(&written, &config)?;
    write_read_only(&manifest_path, &(encoded + "\n"))?;
    Ok((manifest_path, manifest))
}

fn write_read_only(path: &Path, content: &str) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o444)
        .open(path)
        .map_err(|err| TaintLockError::io(path, err))?;
    file.write_all(content.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|err| TaintLockError::io(path, err))
}

// ---------------------------------------------------------------------------------------------
// Protected files
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Binary,
    Configuration,
    Manifest,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Self::Binary => "hook binary",
            Self::Configuration => "hook configuration",
            Self::Manifest => "hook manifest",
        }
    }
}

fn open_regular(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .map_err(|err| TaintLockError::io(path, err))?;
    let meta = file
        .metadata()
        .map_err(|err| TaintLockError::io(path, err))?;
    if !meta.is_file() {
        return Err(hook_error("not a regular file"));
    }
    Ok(file)
}

fn digest(mut file: File, path: &Path) -> Result<String> {
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher).map_err(|err| TaintLockError::io(path, err))?;
    Ok(lowercase_hex(&hasher.finalize()))
}

fn owner_is_trusted(uid: u32) -> bool {
    // Root can replace anything anyway, and this user already controls the supervisor.
    uid == 0 || uid == nix::unistd::geteuid().as_raw()
}

/// Open a file the session relies on, refusing every way another user or the command could have
/// swapped it that is visible from its metadata.
fn open_protected(path: &Path, role: Role, workspace: &Path) -> Result<File> {
    let name = role.name();
    let refuse = |why: &str| Err(hook_error(format!("{name} {why}")));
    if !path.is_absolute() {
        return refuse("path is not absolute");
    }
    match fs::symlink_metadata(path) {
        Err(_) => return refuse("is missing"),
        Ok(meta) if !meta.is_file() => return refuse("is not a regular file"),
        Ok(_) => {}
    }
    if fs::canonicalize(path).ok().as_deref() != Some(path) {
        return refuse("is reached through a symbolic link");
    }
    if path.starts_with(workspace) {
        return refuse("is inside the workspace");
    }
    let file = open_regular(path).map_err(|_| hook_error(format!("{name} cannot be opened")))?;
    let meta = file
        .metadata()
        .map_err(|err| TaintLockError::io(path, err))?;
    if !owner_is_trusted(meta.uid()) {
        return refuse("belongs to another user");
    }
    // A second name could lie in a directory the command can write to.
    if meta.nlink() != 1 {
        return refuse("has more than one hard link; install a separate copy");
    }
    let forbidden = if role == Role::Binary { 0o022 } else { 0o222 };
    if meta.mode() & forbidden != 0 {
        return refuse("is writable");
    }
    if role == Role::Binary && meta.mode() & 0o111 == 0 {
        return refuse("is not executable");
    }
    for dir in path.ancestors().skip(1) {
        let Ok(meta) = fs::metadata(dir) else {
            return refuse("has a parent directory that cannot be checked");
        };
        let sticky = meta.mode() & 0o1000 != 0;
        if !owner_is_trusted(meta.uid()) || (meta.mode() & 0o022 != 0 && !sticky) {
            return refuse("has a parent directory that other users can change");
        }
    }
    Ok(file)
}

fn read_text(file: File, role: Role) -> Result<String> {
    let mut text = String::new();
    let read = file.take(MAX_CONFIG_BYTES + 1).read_to_string(&mut text);
    if read.is_err() || text.len() as u64 > MAX_CONFIG_BYTES {
        return Err(hook_error(format!("{} is not readable text", role.name())));
    }
    Ok(text)
}

impl HookManifest {
    pub fn load(path: &Path, workspace: &Path) -> Result<Self> {
        let text = read_text(
            open_protected(path, Role::Manifest, workspace)?,
            Role::Manifest,
        )?;
        let invalid = || hook_error("hook manifest is not valid");
        let object = parse_strict_object(text.as_bytes()).map_err(|_| invalid())?;
        let manifest: Self =
            serde_json::from_value(Value::Object(object)).map_err(|_| invalid())?;
        if manifest.schema != MANIFEST_SCHEMA {
            return Err(invalid());
        }
        Ok(manifest)
    }
}

// ---------------------------------------------------------------------------------------------
// Session guard
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct HookGuardOptions {
    pub vendor: HookVendor,
    pub manifest_path: PathBuf,
    /// How long the vendor may take to send its first session start receipt.
    pub start_timeout: Duration,
    /// Root of the vendors' administrator configuration. `/` outside tests.
    pub managed_root: PathBuf,
}

impl HookGuardOptions {
    pub fn new(vendor: HookVendor, manifest_path: PathBuf) -> Self {
        Self {
            vendor,
            manifest_path,
            start_timeout: DEFAULT_START_TIMEOUT,
            managed_root: PathBuf::from("/"),
        }
    }
}

/// Everything verified before the command started, kept to be verified again.
#[derive(Debug, Clone)]
pub struct HookGuard {
    options: HookGuardOptions,
    manifest: HookManifest,
    workspace: PathBuf,
    home: PathBuf,
}

impl HookGuard {
    /// Verify files, settings layers and arguments. Nothing has been started yet.
    pub fn preflight(
        options: HookGuardOptions,
        command: &[String],
        workspace: &Path,
        home: &Path,
    ) -> Result<Self> {
        let guard = Self::verify_files(options, workspace, home)?;
        guard.check_command(command)?;
        Ok(guard)
    }

    /// `preflight` without a command to check.
    pub fn verify_files(options: HookGuardOptions, workspace: &Path, home: &Path) -> Result<Self> {
        let manifest = HookManifest::load(&options.manifest_path, workspace)?;
        if manifest.vendor != options.vendor {
            return Err(hook_error("hook manifest is for another vendor"));
        }
        let guard = Self {
            options,
            manifest,
            workspace: workspace.to_path_buf(),
            home: resolve_canonical_path(home),
        };
        guard.check_everything()?;
        Ok(guard)
    }

    pub fn vendor(&self) -> HookVendor {
        self.options.vendor
    }

    pub fn start_timeout(&self) -> Duration {
        self.options.start_timeout
    }

    pub fn manifest(&self) -> &HookManifest {
        &self.manifest
    }

    /// Files the sandboxed command must be able to read, and nothing more.
    pub fn readable_files(&self) -> Vec<PathBuf> {
        vec![
            self.manifest.taintlock_bin.clone(),
            self.manifest.config_path.clone(),
        ]
    }

    fn is_managed(&self) -> bool {
        let managed = managed_config_path(self.vendor(), &self.options.managed_root);
        self.manifest.config_path == managed
    }

    /// Everything, including the binary's digest.
    pub fn check_everything(&self) -> Result<()> {
        self.check_configuration()?;
        let bin = &self.manifest.taintlock_bin;
        let file = open_protected(bin, Role::Binary, &self.workspace)?;
        if digest(file, bin)? != self.manifest.taintlock_bin_sha256 {
            return Err(hook_error("hook binary does not match its recorded digest"));
        }
        Ok(())
    }

    /// The part that is cheap enough to repeat while the command runs.
    pub fn check_configuration(&self) -> Result<()> {
        let now = HookManifest::load(&self.options.manifest_path, &self.workspace)?;
        if now != self.manifest {
            return Err(hook_error("hook manifest changed"));
        }
        let path = &self.manifest.config_path;
        let config = read_text(
            open_protected(path, Role::Configuration, &self.workspace)?,
            Role::Configuration,
        )?;
        if sha256_hex(config.as_bytes()) != self.manifest.config_sha256 {
            return Err(hook_error(
                "hook configuration does not match its recorded digest",
            ));
        }
        self.check_registration(&config)?;
        self.check_layers()
    }

    /// A digest shows that a file did not change, not that it registers the adapter. Only the
    /// generated text is accepted. Claude Code drops a whole settings file, hooks included, when
    /// it is malformed or when any one setting has the wrong type, and still starts. So checking
    /// the `hooks` entry of a file that holds anything else would prove nothing.
    fn check_registration(&self, config: &str) -> Result<()> {
        // Codex skips a hook in any other file unless someone trusted its hash, without saying so.
        if self.vendor() == HookVendor::Codex && !self.is_managed() {
            return Err(hook_error(
                "Codex reads managed hooks only from /etc/codex/requirements.toml; install the configuration there",
            ));
        }
        let bin = &self.manifest.taintlock_bin;
        if config != render_config(self.vendor(), bin, self.is_managed())? {
            return Err(hook_error(
                "hook configuration differs from the generated one",
            ));
        }
        Ok(())
    }

    /// Refuse settings files that could add, replace or disable hooks.
    fn check_layers(&self) -> Result<()> {
        for name in PROJECT_LAYERS {
            // A dangling link counts: the command could create its target.
            if fs::symlink_metadata(self.workspace.join(name)).is_ok() {
                return Err(hook_error(format!(
                    "the workspace contains {name}, which can change or disable hooks"
                )));
            }
        }

        let mut json_layers = BTreeSet::new();
        let mut toml_layers = BTreeSet::new();
        let mut forbidden = BTreeSet::new();
        // Vendors look for project settings in parent directories too.
        let mut roots: Vec<&Path> = self.workspace.ancestors().skip(1).collect();
        roots.push(&self.home);
        match self.vendor() {
            HookVendor::Claude => {
                for root in roots {
                    json_layers.insert(root.join(".claude/settings.json"));
                    json_layers.insert(root.join(".claude/settings.local.json"));
                }
                if let Some(dir) = std::env::var_os("CLAUDE_CONFIG_DIR") {
                    json_layers.insert(Path::new(&dir).join("settings.json"));
                }
                let managed = managed_config_path(HookVendor::Claude, &self.options.managed_root);
                if let Ok(entries) = fs::read_dir(managed.with_file_name("managed-settings.d")) {
                    json_layers.extend(
                        entries
                            .flatten()
                            .map(|e| e.path())
                            .filter(|p| p.extension() == Some(OsStr::new("json"))),
                    );
                }
                json_layers.insert(managed);
                json_layers.remove(&self.manifest.config_path);
            }
            HookVendor::Codex => {
                let mut dirs: Vec<PathBuf> = roots.iter().map(|r| r.join(".codex")).collect();
                dirs.push(self.options.managed_root.join("etc/codex"));
                dirs.extend(std::env::var_os("CODEX_HOME").map(PathBuf::from));
                for dir in dirs {
                    forbidden.insert(dir.join("hooks.json"));
                    toml_layers.insert(dir.join("config.toml"));
                }
            }
        }
        if forbidden.iter().any(|p| fs::symlink_metadata(p).is_ok()) {
            return Err(hook_error("another hooks.json layer is present"));
        }
        for path in &json_layers {
            let Some(text) = read_layer(path)? else {
                continue;
            };
            let settings = parse_strict_object(text.as_bytes())
                .map_err(|_| hook_error("a settings layer is not strict JSON"))?;
            let disables = settings
                .get("disableAllHooks")
                .is_some_and(|v| v != &Value::Bool(false));
            let adds = settings
                .get("hooks")
                .is_some_and(|v| !v.as_object().is_some_and(Map::is_empty));
            if disables || adds {
                return Err(hook_error(
                    "another settings layer adds hooks or disables them",
                ));
            }
        }
        for path in &toml_layers {
            // There is no TOML parser here, so any mention is refused, even in a comment. An
            // escape could spell the word differently, so a backslash is refused as well.
            if read_layer(path)?.is_some_and(|text| text.contains("hook") || text.contains('\\')) {
                return Err(hook_error("another config.toml layer may configure hooks"));
            }
        }
        Ok(())
    }

    /// Refuse arguments that switch hooks off or replace the pinned configuration. Only whole
    /// arguments are compared: a command hidden in a shell string is not understood here, and is
    /// caught by the missing session start receipt instead.
    fn check_command(&self, command: &[String]) -> Result<()> {
        let args = command.get(1..).unwrap_or_default();
        let named = |arg: &String, flag: &str| {
            arg == flag
                || arg
                    .strip_prefix(flag)
                    .is_some_and(|rest| rest.starts_with('='))
        };
        for flag in BYPASS_FLAGS {
            if args.iter().any(|arg| named(arg, flag)) {
                return Err(hook_error(format!("the command uses {flag}")));
            }
        }
        // Every value given to `flag`, as the next argument or after `=`.
        let values = |flag: &str| -> Vec<String> {
            args.iter()
                .enumerate()
                .filter(|(_, arg)| named(arg, flag))
                .map(|(i, arg)| match arg.split_once('=') {
                    Some((_, value)) => value.to_string(),
                    None => args.get(i + 1).cloned().unwrap_or_default(),
                })
                .collect()
        };
        match self.vendor() {
            HookVendor::Claude => {
                let given = values("--settings");
                let pinned = self.manifest.config_path.to_string_lossy();
                let expected = usize::from(!self.is_managed());
                if given.len() != expected || given.iter().any(|value| *value != pinned) {
                    return Err(hook_error(if expected == 1 {
                        "the command must pass --settings once, with the pinned hook configuration"
                    } else {
                        "the command must not pass --settings next to managed hooks"
                    }));
                }
                if expected == 1 && !settings_flag_is_read(args) {
                    return Err(hook_error(
                        "--settings must directly follow the program or an option's value, before any `--`",
                    ));
                }
            }
            HookVendor::Codex => {
                let overrides = ["-c", "--config", "--disable", "--enable"];
                if overrides
                    .iter()
                    .flat_map(|flag| values(flag))
                    .chain(
                        args.iter()
                            .filter_map(|a| a.strip_prefix("-c"))
                            .map(str::to_string),
                    )
                    .any(|value| value.contains("hook") || value.contains("features"))
                {
                    return Err(hook_error("the command overrides hook features"));
                }
                if args
                    .iter()
                    .any(|arg| named(arg, "--profile") || arg.starts_with("-p"))
                {
                    return Err(hook_error("the command selects a configuration profile"));
                }
            }
        }
        Ok(())
    }
}

/// Whether Claude Code reads the first `--settings` as an option. It does not after `--`, or where
/// the option before takes it as a value, and then it starts without the hooks. Options are not
/// known here, so any option but `-p` right before it is refused unless it carries its own value.
fn settings_flag_is_read(args: &[String]) -> bool {
    let Some(at) = args.iter().position(|arg| arg.starts_with("--settings")) else {
        return false;
    };
    let before = &args[..at];
    !before.iter().any(|arg| arg == "--")
        && before.last().is_none_or(|arg| {
            !arg.starts_with('-') || arg.contains('=') || arg == "-p" || arg == "--print"
        })
}

/// Content of a settings layer, `None` if it does not exist, and an error if it cannot be judged.
fn read_layer(path: &Path) -> Result<Option<String>> {
    // `ENOTDIR` as well: a file where a directory is expected holds no layer.
    match fs::metadata(path) {
        Err(err)
            if err.kind() == std::io::ErrorKind::NotFound
                || err.raw_os_error() == Some(nix::libc::ENOTDIR) =>
        {
            Ok(None)
        }
        Ok(meta) if meta.is_file() && meta.len() <= MAX_CONFIG_BYTES => fs::read_to_string(path)
            .map(Some)
            .map_err(|_| hook_error("a settings layer cannot be read")),
        _ => Err(hook_error("a settings layer cannot be read")),
    }
}
