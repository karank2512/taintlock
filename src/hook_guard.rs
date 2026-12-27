//! Generated vendor hook configuration, and the checks `run --require-hooks` makes around a
//! session.
//!
//! What this establishes: before the command starts, the pinned files have the recorded digests,
//! register exactly the expected handlers of the vendor, are reached without symbolic links and are not
//! writable by other users, and no known settings layer adds, disables or suppresses hooks. By
//! default the command must also be the pinned vendor binary.
//!
//! What is compared again, and when:
//! * The whole hook configuration, the manifest, and the whole content of every known settings
//!   layer: about every 200 ms while the command runs, and once after it ends.
//! * The digests of the TaintLock binary and the vendor binary: only before the command starts and
//!   after it ends.
//!
//! What it does not establish:
//! * Without root, the files belong to the same user as the command. The sandbox keeps the command
//!   from writing outside the workspace and the session directory, but Landlock does not restrict
//!   `chmod`, and any process outside the sandbox can replace the files. A change that is undone
//!   between two checks is not seen. Only files and parent directories of another owner, or a
//!   read-only mount, close that gap.
//! * The workspace is writable, so a settings file can appear there during a session. It is found
//!   at the next check, not prevented.
//! * One vendor file is pinned. An interpreter it names and other files it loads are not.
//! * A session start receipt shows that one hook ran. It does not show that later tools will be
//!   reported, and any descendant that inherits the session token could have sent it.
//! * Plugins, remotely managed settings and other hook sources outside the listed layers are not
//!   inspected.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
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

/// Variables removed from the command's environment. They switch hooks off, or make a shell, a
/// loader or a script runtime run other code first.
pub const REMOVED_ENV: [&str; 10] = [
    "CLAUDE_CODE_SIMPLE",
    "CLAUDE_CODE_SAFE_MODE",
    "BASH_ENV",
    "ENV",
    "LD_PRELOAD",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "NODE_OPTIONS",
    "BUN_OPTIONS",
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
    /// The vendor CLI this configuration is for. Without it only an arbitrary command can run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_bin: Option<PinnedFile>,
    /// The configuration also turns off shell commands in the text of skills.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deny_shell: bool,
}

/// A file by its canonical path and the digest of its whole content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedFile {
    pub path: PathBuf,
    pub sha256: String,
}

impl PinnedFile {
    fn pin(path: &Path) -> Result<Self> {
        let path = fs::canonicalize(path).map_err(|err| TaintLockError::io(path, err))?;
        let sha256 = digest(open_regular(&path)?, &path)?;
        Ok(Self { path, sha256 })
    }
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
    let groups = HookEvent::of(HookVendor::Claude).iter().map(|event| {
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

/// The registered handler as a program and its arguments, the way the vendor runs it.
pub(crate) fn handler_command(vendor: HookVendor, bin: &Path, event: HookEvent) -> Vec<String> {
    let bin = bin.to_string_lossy();
    match vendor {
        HookVendor::Claude => [
            &*bin,
            SUBCOMMAND,
            "--vendor",
            "claude",
            "--event",
            event.as_str(),
        ]
        .map(str::to_string)
        .to_vec(),
        HookVendor::Codex => {
            let shell = ["/bin/sh".to_string(), "-c".to_string()];
            let line = codex_handler(&bin, event.as_str());
            shell.into_iter().chain([line]).collect()
        }
    }
}

fn codex_handler(bin: &str, event: &str) -> String {
    format!("exec {bin} {SUBCOMMAND} --vendor codex --event {event}")
}

/// Claude Code runs shell lines in the text of a skill or custom command itself, before the model
/// sees the text, and reports them as `PreSkillShellCommand` only. This setting replaces them with
/// a placeholder instead. Its description names the user, project and plugin sources, not skills
/// that come with the program or with administrator settings. Those are left to the hook.
const SKILL_SHELL_SETTING: &str = "disableSkillShellExecution";

/// The configuration that registers the adapter for every event it handles.
/// `managed` says that the file is the vendor's administrator configuration, and `deny_shell` that
/// the policy denies every shell call.
pub fn render_config(
    vendor: HookVendor,
    bin: &Path,
    managed: bool,
    deny_shell: bool,
) -> Result<String> {
    let path = plain_path(bin)?;
    match vendor {
        HookVendor::Claude => {
            let mut root = json!({"disableAllHooks": false, "hooks": claude_hooks(path)});
            if managed {
                root["allowManagedHooksOnly"] = json!(true);
            }
            if deny_shell {
                root[SKILL_SHELL_SETTING] = json!(true);
            }
            serde_json::to_string_pretty(&root)
                .map(|text| text + "\n")
                .map_err(|_| hook_error("could not encode the hook configuration"))
        }
        HookVendor::Codex if deny_shell => Err(hook_error(
            "only Claude Code has a setting for shell commands in skills",
        )),
        HookVendor::Codex => {
            let dir = bin.parent().map(plain_path).transpose()?.unwrap_or("/");
            let mut out = format!(
                "allow_managed_hooks_only = true\n\
                 allowed_web_search_modes = [\"disabled\"]\n\n\
                 [features]\nhooks = true\napps = false\nplugins = false\n\n\
                 [hooks]\nmanaged_dir = \"{dir}\"\n"
            );
            for event in HookEvent::of(vendor).iter().map(|event| event.as_str()) {
                out.push_str(&format!(
                    "\n[[hooks.{event}]]\n[[hooks.{event}.hooks]]\ntype = \"command\"\n\
                     command = \"{}\"\n\
                     timeout = {VENDOR_TIMEOUT_SECS}\nonFailure = \"block\"\n",
                    codex_handler(path, event)
                ));
            }
            Ok(out)
        }
    }
}

/// Write the configuration and its manifest as new read-only files in `out_dir`.
/// `install_path` is where the configuration will be placed, if not there. `vendor_bin` is the
/// vendor CLI to pin. `deny_shell` is for a policy with `shell_network_write: deny`.
pub fn emit(
    vendor: HookVendor,
    bin: &Path,
    out_dir: &Path,
    install_path: Option<&Path>,
    vendor_bin: Option<&Path>,
    deny_shell: bool,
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
    let config = render_config(vendor, &bin, managed, deny_shell)?;
    let manifest = HookManifest {
        schema: MANIFEST_SCHEMA.to_string(),
        vendor,
        taintlock_bin_sha256: digest(open_regular(&bin)?, &bin)?,
        taintlock_bin: bin,
        config_path,
        config_sha256: sha256_hex(config.as_bytes()),
        vendor_bin: vendor_bin.map(PinnedFile::pin).transpose()?,
        deny_shell,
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
    Vendor,
    Configuration,
    Manifest,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Self::Binary => "hook binary",
            Self::Vendor => "vendor binary",
            Self::Configuration => "hook configuration",
            Self::Manifest => "hook manifest",
        }
    }

    fn is_program(self) -> bool {
        matches!(self, Self::Binary | Self::Vendor)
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
    // A second name could lie in a directory the command can write to. Package managers link vendor
    // files, which is harmless while only root can change them.
    let root_only = meta.uid() == 0 && !nix::unistd::geteuid().is_root();
    if meta.nlink() != 1 && !(role == Role::Vendor && root_only) {
        return refuse("has more than one hard link; install a separate copy");
    }
    let forbidden = if role.is_program() { 0o022 } else { 0o222 };
    if meta.mode() & forbidden != 0 {
        return refuse("is writable");
    }
    if role.is_program() && meta.mode() & 0o111 == 0 {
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

/// What the supervised command may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookLaunch {
    /// Only the vendor binary pinned in the manifest, started by its canonical path.
    PinnedVendor,
    /// Any program that is given the hook configuration. Nothing shows that it is the vendor's, so
    /// such a session never qualifies.
    ArbitraryCommand,
}

impl HookLaunch {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PinnedVendor => "pinned_vendor",
            Self::ArbitraryCommand => "arbitrary_command",
        }
    }
}

#[derive(Debug, Clone)]
pub struct HookGuardOptions {
    pub vendor: HookVendor,
    pub manifest_path: PathBuf,
    /// How long the vendor may take to send its first session start receipt.
    pub start_timeout: Duration,
    /// Root of the vendors' administrator configuration. `/` outside tests.
    pub managed_root: PathBuf,
    pub launch: HookLaunch,
}

impl HookGuardOptions {
    pub fn new(vendor: HookVendor, manifest_path: PathBuf) -> Self {
        Self {
            vendor,
            manifest_path,
            start_timeout: DEFAULT_START_TIMEOUT,
            managed_root: PathBuf::from("/"),
            launch: HookLaunch::PinnedVendor,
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
    layers: Layers,
}

/// Digest of the whole content of every settings layer, `None` for one that does not exist.
type Layers = BTreeMap<PathBuf, Option<String>>;

impl HookGuard {
    /// Verify files, settings layers, arguments and the program. Nothing has been started yet.
    pub fn preflight(
        options: HookGuardOptions,
        command: &[String],
        workspace: &Path,
        home: &Path,
    ) -> Result<Self> {
        let guard = Self::verify_files(options, workspace, home)?;
        guard.check_command(command)?;
        guard.check_program(command)?;
        Ok(guard)
    }

    /// `preflight` without a command to check.
    pub fn verify_files(options: HookGuardOptions, workspace: &Path, home: &Path) -> Result<Self> {
        let manifest = HookManifest::load(&options.manifest_path, workspace)?;
        if manifest.vendor != options.vendor {
            return Err(hook_error("hook manifest is for another vendor"));
        }
        let mut guard = Self {
            options,
            manifest,
            workspace: workspace.to_path_buf(),
            home: resolve_canonical_path(home),
            layers: Layers::new(),
        };
        guard.layers = guard.read_layers()?;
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

    pub fn launch(&self) -> HookLaunch {
        self.options.launch
    }

    /// The vendor binary, if this session may start nothing else.
    fn launched_vendor(&self) -> Option<&PinnedFile> {
        let pinned = self.manifest.vendor_bin.as_ref();
        pinned.filter(|_| self.launch() == HookLaunch::PinnedVendor)
    }

    /// The command to start. A pinned vendor is named by the path that was verified, so no later
    /// `PATH` lookup can choose another file.
    pub fn bound_command(&self, command: &[String]) -> Vec<String> {
        let mut bound = command.to_vec();
        if let (Some(program), Some(vendor)) = (bound.first_mut(), self.launched_vendor()) {
            *program = vendor.path.to_string_lossy().into_owned();
        }
        bound
    }

    /// Files the sandboxed command must be able to read, and nothing more.
    pub fn readable_files(&self) -> Vec<PathBuf> {
        let mut files = vec![
            self.manifest.taintlock_bin.clone(),
            self.manifest.config_path.clone(),
        ];
        files.extend(self.launched_vendor().map(|vendor| vendor.path.clone()));
        files
    }

    fn is_managed(&self) -> bool {
        let managed = managed_config_path(self.vendor(), &self.options.managed_root);
        self.manifest.config_path == managed
    }

    /// Everything, including the digests of the binaries.
    pub fn check_everything(&self) -> Result<()> {
        self.check_configuration()?;
        let bin = &self.manifest.taintlock_bin;
        let file = open_protected(bin, Role::Binary, &self.workspace)?;
        if digest(file, bin)? != self.manifest.taintlock_bin_sha256 {
            return Err(hook_error("hook binary does not match its recorded digest"));
        }
        if let Some(vendor) = &self.manifest.vendor_bin {
            let file = open_protected(&vendor.path, Role::Vendor, &self.workspace)?;
            if digest(file, &vendor.path)? != vendor.sha256 {
                return Err(hook_error(
                    "vendor binary does not match its recorded digest",
                ));
            }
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
        // Every setting counts, not only those known to concern hooks.
        if self.read_layers()? != self.layers {
            return Err(hook_error("a settings layer changed"));
        }
        Ok(())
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
        let expected = render_config(
            self.vendor(),
            &self.manifest.taintlock_bin,
            self.is_managed(),
            self.manifest.deny_shell,
        )?;
        if config != expected {
            return Err(hook_error(
                "hook configuration differs from the generated one",
            ));
        }
        Ok(())
    }

    /// Refuse settings files that could add, replace or disable hooks, and return what was read. A
    /// file or directory that cannot be examined is refused like one that says the wrong thing.
    fn read_layers(&self) -> Result<Layers> {
        for name in PROJECT_LAYERS {
            // A dangling link counts: the command could create its target.
            if !is_absent(&self.workspace.join(name))? {
                return Err(hook_error(format!(
                    "the workspace contains {name}, which can change or disable hooks"
                )));
            }
        }

        let mut json_layers = BTreeSet::new();
        let mut toml_layers = BTreeSet::new();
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
                let drop_ins = list_directory(&managed.with_file_name("managed-settings.d"))?;
                let is_json = |p: &PathBuf| p.extension() == Some(OsStr::new("json"));
                json_layers.extend(drop_ins.into_iter().filter(is_json));
                json_layers.insert(managed);
                json_layers.remove(&self.manifest.config_path);
            }
            HookVendor::Codex => {
                let mut dirs: Vec<PathBuf> = roots.iter().map(|r| r.join(".codex")).collect();
                dirs.push(self.options.managed_root.join("etc/codex"));
                dirs.extend(std::env::var_os("CODEX_HOME").map(PathBuf::from));
                for dir in dirs {
                    if !is_absent(&dir.join("hooks.json"))? {
                        return Err(hook_error("another hooks.json layer is present"));
                    }
                    toml_layers.insert(dir.join("config.toml"));
                }
            }
        }

        let mut layers = Layers::new();
        for path in json_layers {
            let text = read_layer(&path)?;
            if let Some(text) = &text {
                self.check_json_layer(text)?;
            }
            layers.insert(path, text.map(|text| sha256_hex(text.as_bytes())));
        }
        for path in toml_layers {
            let text = read_layer(&path)?;
            // There is no TOML parser here, so any mention is refused, even in a comment. An
            // escape could spell the word differently, so a backslash is refused as well.
            if text
                .as_ref()
                .is_some_and(|text| text.contains("hook") || text.contains('\\'))
            {
                return Err(hook_error("another config.toml layer may configure hooks"));
            }
            layers.insert(path, text.map(|text| sha256_hex(text.as_bytes())));
        }
        Ok(layers)
    }

    fn check_json_layer(&self, text: &str) -> Result<()> {
        let settings = parse_strict_object(text.as_bytes())
            .map_err(|_| hook_error("a settings layer is not strict JSON"))?;
        let set = |name: &str| settings.get(name).is_some_and(|v| v != &Value::Bool(false));
        let adds = settings
            .get("hooks")
            .is_some_and(|v| !v.as_object().is_some_and(Map::is_empty));
        if set("disableAllHooks") || adds {
            return Err(hook_error(
                "another settings layer adds hooks or disables them",
            ));
        }
        // Which layer wins depends on the vendor, so no other layer may say otherwise.
        let reopens = settings
            .get(SKILL_SHELL_SETTING)
            .is_some_and(|v| v != &Value::Bool(true));
        if self.manifest.deny_shell && reopens {
            return Err(hook_error(
                "another settings layer sets disableSkillShellExecution to something else than true",
            ));
        }
        // It makes the vendor ignore every hook that is not managed, without an error.
        if set("allowManagedHooksOnly") && !self.is_managed() {
            return Err(hook_error(
                "a settings layer sets allowManagedHooksOnly, which suppresses hooks passed with --settings",
            ));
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
        match self.vendor() {
            HookVendor::Claude => {
                let given = claude_settings(args)?;
                let pinned = self.manifest.config_path.to_string_lossy();
                match given {
                    None if self.is_managed() => {}
                    Some(value) if !self.is_managed() && value == pinned => {}
                    _ if self.is_managed() => {
                        return Err(hook_error(
                            "the command must not pass --settings next to managed hooks",
                        ))
                    }
                    _ => return Err(hook_error(
                        "the command must pass --settings once, with the pinned hook configuration",
                    )),
                }
            }
            HookVendor::Codex => {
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

    /// Refuse to start any program but the pinned vendor binary, unless that was asked for.
    fn check_program(&self, command: &[String]) -> Result<()> {
        if self.launch() == HookLaunch::ArbitraryCommand {
            return Ok(());
        }
        let Some(vendor) = &self.manifest.vendor_bin else {
            return Err(hook_error(
                "the hook manifest does not pin a vendor binary; emit it again with --vendor-bin",
            ));
        };
        let program = command.first().map(String::as_str).unwrap_or_default();
        if find_program(program, &self.workspace).as_ref() != Some(&vendor.path) {
            return Err(hook_error(
                "the command does not start the vendor binary pinned in the hook manifest",
            ));
        }
        Ok(())
    }
}

/// The file a program name leads to, looked up like the launcher would.
fn find_program(program: &str, cwd: &Path) -> Option<PathBuf> {
    if program.contains('/') {
        return fs::canonicalize(cwd.join(program)).ok();
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| cwd.join(dir).join(program))
        .find(|file| {
            fs::metadata(file).is_ok_and(|meta| meta.is_file() && meta.mode() & 0o111 != 0)
        })
        .and_then(|file| fs::canonicalize(file).ok())
}

/// The value of the only `--settings` option, `None` without one. This is the single reading of
/// that option: where it stands and what it holds are decided for the same argument. Claude Code
/// does not read it after `--`, or where the option before takes it as a value, and then starts
/// without the hooks. Options are not known here, so any option but `-p` right before it is
/// refused unless it carries its own value.
fn claude_settings(args: &[String]) -> Result<Option<&str>> {
    let mut found = None;
    let mut before: Option<&str> = None;
    let mut rest = args.iter().map(String::as_str);
    while let Some(arg) = rest.next() {
        let Some(suffix) = arg.strip_prefix("--settings") else {
            if arg == "--" && rest.clone().any(|later| later.starts_with("--settings")) {
                return Err(hook_error("--settings must stand before any `--`"));
            }
            before = Some(arg);
            continue;
        };
        let value = match suffix.strip_prefix('=') {
            Some(value) => value,
            None if suffix.is_empty() => rest
                .next()
                .ok_or_else(|| hook_error("--settings needs a value"))?,
            None => return Err(hook_error("the command has an option like --settings")),
        };
        let own_value = |arg: &str| {
            arg.strip_prefix("--")
                .and_then(|option| option.split_once('='))
                .is_some_and(|(name, _)| !name.is_empty())
        };
        if before.is_some_and(|arg| {
            arg.starts_with('-') && arg != "-p" && arg != "--print" && !own_value(arg)
        }) {
            return Err(hook_error(
                "--settings must directly follow the program, -p or an option's value",
            ));
        }
        if found.replace(value).is_some() {
            return Err(hook_error("the command must pass --settings only once"));
        }
        before = Some(value);
    }
    Ok(found)
}

/// Whether nothing at all has this name. Any other reason for not finding it is an error.
fn is_absent(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(true),
        Err(_) => Err(hook_error("a settings layer cannot be checked")),
    }
}

/// Entries of a directory that need not exist.
fn list_directory(path: &Path) -> Result<Vec<PathBuf>> {
    if is_absent(path)? {
        return Ok(Vec::new());
    }
    fs::read_dir(path)
        .and_then(|entries| entries.map(|entry| entry.map(|e| e.path())).collect())
        .map_err(|_| hook_error("a settings directory cannot be listed"))
}

/// Content of a settings layer, `None` if it does not exist, and an error if it cannot be judged.
/// A link without a target is an error too, because the target can appear later.
fn read_layer(path: &Path) -> Result<Option<String>> {
    if is_absent(path)? {
        return Ok(None);
    }
    let read = || -> std::io::Result<Option<String>> {
        // A pipe in place of the file must not block this.
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NONBLOCK)
            .open(path)?;
        if !file.metadata()?.is_file() {
            return Ok(None);
        }
        let mut text = String::new();
        file.take(MAX_CONFIG_BYTES + 1).read_to_string(&mut text)?;
        Ok(Some(text))
    };
    match read() {
        Ok(Some(text)) if text.len() as u64 <= MAX_CONFIG_BYTES => Ok(Some(text)),
        _ => Err(hook_error("a settings layer cannot be read")),
    }
}
