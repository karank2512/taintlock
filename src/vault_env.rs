//! Secretless mode (`taintlock run --vault`): which credentials are captured, what each may be used
//! for, how their values leave the supervisor's environment, and what the command could still read.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::env;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use nix::fcntl::{fcntl, FcntlArg, FdFlag, OFlag};
use nix::sys::stat::fstat;
use nix::unistd::{close, lseek, read, write, Whence};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::ca::CHILD_CA_ENV_VARS;
use crate::claude_config::CONFIG_DIR_ENV;
use crate::compose::BoxSpec;
use crate::config::{
    validate_basic_username, Config, InjectScheme, SecretConfig, SecretInjectionRule, SecretSource,
};
use crate::dotenv::{read_pairs, Pair, MAX_NAME_LEN, MAX_VALUE_LEN};
use crate::error::{Result, TaintLockError};
use crate::lockfile::{canonical_json_string, sha256_hex};
use crate::mcp_preview::ApprovalPreview;
use crate::pending::PendingHoldGate;
use crate::sandbox::{expand_path, resolve_canonical_path, SandboxSpec, LINUX_SYSTEM_READ_ROOTS};
use crate::scrubber::ScrubRuleSet;
use crate::taint::{
    mint_random_hex_token, ApprovalDecision, ApprovalGate, SinkAction, TaintSnapshot,
};
use crate::vault::{
    require_env_value, SecretBackend, SecretOrigin, SecretVault, TokenFormat, VaultItem,
    DEFAULT_VAULT_PORT, HANDLE_PREFIX, PHANTOM_PREFIX,
};

/// The hidden subcommand a vault session continues in once its values have left the environment.
pub const EXEC_SUBCOMMAND: &str = "__vault-exec";
/// User name of the `github-git-basic` preset unless another is chosen.
pub const DEFAULT_GIT_USERNAME: &str = "x-access-token";

const MIN_CAPTURED_LEN: usize = 8;
const MIN_POLICY_LEN: usize = 4;
/// A shorter value can be confirmed by guessing, because a match is visible to the session.
const GUESSABLE_LEN: usize = 16;
const MAX_HANDOFF_BYTES: usize = 1024 * 1024;

const SCAN_DEPTH: usize = 4;
const SCAN_ENTRIES: usize = 2_000;
const SCAN_FILE_BYTES: u64 = 1024 * 1024;
/// Directories with other people's files. Their content is not searched.
const SCAN_SKIPPED_DIRS: [&str; 4] = [".git", "node_modules", "target", ".venv"];

const PROXY_ENV_VARS: [&str; 8] = [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
];

fn vault_error(message: String) -> TaintLockError {
    TaintLockError::Vault(message)
}

/// Accept a name that can hold a captured credential: an environment name that TaintLock does not
/// set or need itself.
pub(crate) fn check_capture_name(name: &str) -> Result<()> {
    let mut bytes = name.bytes();
    let first = bytes.next();
    let valid = first.is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && name.len() <= MAX_NAME_LEN;
    if !valid {
        return Err(TaintLockError::ConfigValidation(
            "a captured name must match [A-Za-z_][A-Za-z0-9_]{0,63}".to_string(),
        ));
    }
    let reserved = ["PATH", "HOME", "TMPDIR", CONFIG_DIR_ENV].contains(&name)
        || name.starts_with("TAINTLOCK_")
        || PROXY_ENV_VARS.contains(&name)
        || CHILD_CA_ENV_VARS.contains(&name);
    if reserved {
        return Err(TaintLockError::ConfigValidation(format!(
            "'{name}' is reserved: TaintLock sets or needs this variable, so it cannot be captured"
        )));
    }
    Ok(())
}

/// A vault session matches the name that TLS was made for, and an IP address has none.
pub(crate) fn check_binding_hosts(secret: &SecretConfig) -> Result<()> {
    let literal = |rule: &&SecretInjectionRule| rule.host.parse::<std::net::IpAddr>().is_ok();
    match secret.inject.iter().find(literal) {
        Some(rule) => Err(TaintLockError::ConfigValidation(format!(
            "secret '{}' is bound to the IP address {}; --vault needs a host name",
            secret.name, rule.host
        ))),
        None => Ok(()),
    }
}

/// Where captured values are read from.
pub trait EnvSource: Send + Sync {
    /// The value of `name`, or `None` if it is unset or empty.
    fn get(&self, name: &str) -> Result<Option<Zeroizing<String>>>;
}

/// The environment this process was started with.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessEnv;

impl EnvSource for ProcessEnv {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<String>>> {
        let Some(value) = env::var_os(name).filter(|value| !value.is_empty()) else {
            return Ok(None);
        };
        match value.into_string() {
            Ok(value) => Ok(Some(Zeroizing::new(value))),
            Err(_) => Err(vault_error(format!(
                "the value of {name} is not valid UTF-8"
            ))),
        }
    }
}

/// Values that are in no environment any more.
#[derive(Clone, Default)]
pub struct SealedEnv(BTreeMap<String, Zeroizing<String>>);

impl SealedEnv {
    pub fn new<I>(values: I) -> Self
    where
        I: IntoIterator<Item = (String, Zeroizing<String>)>,
    {
        Self(values.into_iter().collect())
    }
}

impl EnvSource for SealedEnv {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<String>>> {
        Ok(self.0.get(name).filter(|value| !value.is_empty()).cloned())
    }
}

impl fmt::Debug for SealedEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SealedEnv").field(&self.0.keys()).finish()
    }
}

/// What the command line adds to the policy's `vault:` block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VaultRunOptions {
    pub captures: Vec<String>,
    /// Dotenv files, seen from the current directory.
    pub env_files: Vec<PathBuf>,
    pub no_presets: bool,
    pub preset_opt_in: Vec<String>,
    pub git_username: Option<String>,
    pub tier0_credentials: Vec<String>,
    pub accept_readable: Vec<String>,
}

/// A vault session to start: its settings and the values that were taken out of the environment.
#[derive(Clone)]
pub struct VaultLaunch {
    pub options: VaultRunOptions,
    pub env: Arc<dyn EnvSource>,
    /// The binding set that was in force before the environment was sealed.
    pub expected_binding_sha256: Option<String>,
}

/// A preset that needs a scope, as written after `--vault-preset`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum PresetOptIn {
    /// `None` is `*`: every path of the API.
    ApiWrite(Option<String>),
    GitBasic(String),
}

impl PresetOptIn {
    pub fn parse(text: &str) -> Result<Self> {
        let repository = |scope: &str| {
            let part = |part: &str| {
                let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
                !part.is_empty()
                    && part.len() <= 100
                    && !part.starts_with('.')
                    && part.bytes().all(plain)
            };
            let valid = scope
                .split_once('/')
                .is_some_and(|(owner, name)| part(owner) && part(name));
            valid.then(|| scope.to_string())
        };
        let parsed = match text.split_once('=') {
            Some(("github-api-write", "*")) => Some(Self::ApiWrite(None)),
            Some(("github-api-write", scope)) => repository(scope).map(|r| Self::ApiWrite(Some(r))),
            Some(("github-git-basic", scope)) => repository(scope).map(Self::GitBasic),
            _ => None,
        };
        parsed.ok_or_else(|| {
            TaintLockError::ConfigValidation(
                "a preset opt-in must be github-api-write=OWNER/REPO, github-api-write=* or \
                 github-git-basic=OWNER/REPO"
                    .to_string(),
            )
        })
    }

    fn host(&self) -> &'static str {
        match self {
            Self::ApiWrite(_) => GITHUB_API,
            Self::GitBasic(_) => "github.com",
        }
    }

    fn rules(&self, git_username: &str) -> Vec<SecretInjectionRule> {
        match self {
            Self::ApiWrite(scope) => {
                let path = match scope {
                    Some(repository) => format!("/repos/{repository}/"),
                    None => "/".to_string(),
                };
                github_api_rules(&["POST", "PATCH", "PUT", "DELETE"], &path)
            }
            Self::GitBasic(repository) => [".git/", "/"]
                .map(|end| SecretInjectionRule {
                    scheme: InjectScheme::BasicPassword,
                    basic_username: Some(git_username.to_string()),
                    ..header_rule(
                        self.host(),
                        &["GET", "POST"],
                        &format!("/{repository}{end}"),
                        "Authorization",
                        None,
                    )
                })
                .into(),
        }
    }
}

impl fmt::Display for PresetOptIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ApiWrite(scope) => {
                write!(f, "github-api-write={}", scope.as_deref().unwrap_or("*"))
            }
            Self::GitBasic(repository) => write!(f, "github-git-basic={repository}"),
        }
    }
}

const GITHUB_API: &str = "api.github.com";
const GITHUB_NAMES: [&str; 2] = ["GITHUB_TOKEN", "GH_TOKEN"];

/// Names that `--vault` captures by itself when they are set.
pub const PRESET_NAMES: [&str; 7] = [
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
];

fn header_rule(
    host: &str,
    methods: &[&str],
    path_prefix: &str,
    header: &str,
    prefix: Option<&str>,
) -> SecretInjectionRule {
    SecretInjectionRule {
        host: host.to_string(),
        methods: methods.iter().map(|method| method.to_string()).collect(),
        path_prefix: path_prefix.to_string(),
        header: header.to_string(),
        prefix: prefix.map(str::to_string),
        scheme: InjectScheme::Header,
        basic_username: None,
        port: Some(DEFAULT_VAULT_PORT),
    }
}

fn github_api_rules(methods: &[&str], path: &str) -> Vec<SecretInjectionRule> {
    ["Bearer ", "token "]
        .map(|prefix| header_rule(GITHUB_API, methods, path, "Authorization", Some(prefix)))
        .into()
}

/// The built-in bindings of `name`. A name without any can be captured but not used.
pub fn preset_rules(name: &str) -> Vec<SecretInjectionRule> {
    match name {
        "OPENAI_API_KEY" => vec![header_rule(
            "api.openai.com",
            &["GET", "POST", "DELETE"],
            "/v1/",
            "Authorization",
            Some("Bearer "),
        )],
        "ANTHROPIC_API_KEY" => vec![header_rule(
            "api.anthropic.com",
            &["GET", "POST"],
            "/v1/",
            "x-api-key",
            None,
        )],
        name if GITHUB_NAMES.contains(&name) => github_api_rules(&["GET", "HEAD"], "/"),
        _ => Vec::new(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ValueSource {
    ParentEnv {
        var: String,
    },
    /// Index into the plan's dotenv files.
    Dotenv(usize),
    PolicyEnvFile {
        path: PathBuf,
        key: String,
    },
    Keychain {
        service: String,
        account: String,
    },
}

impl ValueSource {
    fn describe(&self) -> &'static str {
        match self {
            Self::ParentEnv { .. } => "the environment",
            Self::Dotenv(_) | Self::PolicyEnvFile { .. } => "a dotenv file",
            Self::Keychain { .. } => "the keychain",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BindingOrigin {
    Policy,
    Preset,
    WithholdOnly,
}

impl BindingOrigin {
    fn as_str(self) -> &'static str {
        match self {
            Self::Policy => "policy",
            Self::Preset => "preset",
            Self::WithholdOnly => "withhold_only",
        }
    }
}

struct PlannedSecret {
    name: String,
    source: ValueSource,
    value: Option<Zeroizing<String>>,
    inject: Vec<SecretInjectionRule>,
    binding: BindingOrigin,
}

/// A file that holds vaulted values. It is opened once; everything is read from that descriptor.
/// It may have any size. Only the search for copies has a limit for each file.
struct DeclaredFile {
    path: PathBuf,
    canonical: PathBuf,
    file: File,
    identity: (u64, u64),
    names: Vec<String>,
}

impl DeclaredFile {
    fn open(path: &Path) -> Result<Self> {
        let fail = |err| TaintLockError::io(path, err);
        let canonical = fs::canonicalize(path).map_err(fail)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(OFlag::O_NONBLOCK.bits())
            .open(&canonical)
            .map_err(fail)?;
        let meta = file.metadata().map_err(fail)?;
        if !meta.is_file() {
            return Err(vault_error(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
        Ok(Self {
            path: path.to_path_buf(),
            canonical,
            identity: (meta.dev(), meta.ino()),
            file,
            names: Vec::new(),
        })
    }

    /// Call `each` for every assignment, or only for the first one of `key`. This reads the file to
    /// its end, in a fixed amount of memory.
    fn read_pairs(&self, key: Option<&str>, each: impl FnMut(Pair) -> Result<()>) -> Result<()> {
        read_pairs(&self.file, &self.path, key, each)
    }

    /// Refuse if the path leads to another file than the one that was read.
    fn recheck(&self) -> Result<()> {
        let now = fs::canonicalize(&self.path).and_then(|canonical| {
            let meta = fs::metadata(&canonical)?;
            Ok((canonical, (meta.dev(), meta.ino())))
        });
        match now {
            Ok((canonical, identity))
                if canonical == self.canonical && identity == self.identity =>
            {
                Ok(())
            }
            _ => Err(vault_error(format!(
                "{} changed while the session was starting",
                self.path.display()
            ))),
        }
    }

    fn has_other_names(&self) -> bool {
        self.file.metadata().map_or(true, |meta| meta.nlink() > 1)
    }
}

/// What a vault session captures and what each value may be used for, before anything is started.
pub struct VaultPlan {
    secrets: Vec<PlannedSecret>,
    files: Vec<DeclaredFile>,
    presets: bool,
    opt_ins: BTreeSet<PresetOptIn>,
    git_username: String,
    tier0: BTreeSet<String>,
    accepted: BTreeSet<String>,
    notices: Vec<String>,
}

impl fmt::Debug for VaultPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<_> = self.secrets.iter().map(|secret| &secret.name).collect();
        f.debug_struct("VaultPlan")
            .field("names", &names)
            .field("tier0", &self.tier0)
            .field("accepted", &self.accepted)
            .finish()
    }
}

impl VaultPlan {
    /// Resolve the capture list and the bindings. `base_dir` is the directory of the policy file.
    pub fn resolve(
        cfg: &Config,
        options: &VaultRunOptions,
        env: &dyn EnvSource,
        base_dir: &Path,
        home: &Path,
    ) -> Result<Self> {
        let policy = cfg
            .vault
            .clone()
            .unwrap_or_else(|| crate::config::VaultConfig {
                enabled: false,
                capture_env: Vec::new(),
                env_files: Vec::new(),
                presets: true,
                preset_opt_in: Vec::new(),
                git_username: None,
                tier0_credentials: Vec::new(),
            });
        let set = |policy: &[String], added: &[String]| -> Result<BTreeSet<String>> {
            let names = policy.iter().chain(added);
            names
                .map(|name| check_capture_name(name).map(|()| name.clone()))
                .collect()
        };
        let opt_ins = policy.preset_opt_in.iter().chain(&options.preset_opt_in);
        let git_username = options.git_username.clone().or(policy.git_username);
        let mut plan = Self {
            secrets: Vec::new(),
            files: Vec::new(),
            presets: policy.presets && !options.no_presets,
            opt_ins: opt_ins
                .map(|text| PresetOptIn::parse(text))
                .collect::<Result<_>>()?,
            git_username: git_username.unwrap_or_else(|| DEFAULT_GIT_USERNAME.to_string()),
            tier0: set(&policy.tier0_credentials, &options.tier0_credentials)?,
            accepted: set(&[], &options.accept_readable)?,
            notices: Vec::new(),
        };
        validate_basic_username(&plan.git_username)?;

        let mut values: BTreeMap<String, (ValueSource, Option<Zeroizing<String>>)> =
            BTreeMap::new();
        let policy_files = policy.env_files.iter();
        let mut files: Vec<PathBuf> = policy_files
            .map(|path| expand_path(path, base_dir, home))
            .collect();
        files.extend(options.env_files.iter().cloned());
        for path in files {
            plan.import_dotenv(&path, &mut values)?;
        }
        for name in set(&policy.capture_env, &options.captures)? {
            if values.contains_key(&name) {
                return Err(TaintLockError::CliUsage(format!(
                    "{name} is captured twice: from the environment and from a dotenv file"
                )));
            }
            let value = required(env, &name, &name)?;
            values.insert(
                name.clone(),
                (ValueSource::ParentEnv { var: name }, Some(value)),
            );
        }
        let mut policy_secrets = BTreeMap::new();
        for secret in &cfg.secrets {
            check_capture_name(&secret.name)?;
            check_binding_hosts(secret)?;
            policy_secrets.insert(secret.name.as_str(), secret);
            if values.contains_key(&secret.name) {
                continue;
            }
            let (source, value) = match &secret.source {
                SecretSource::EnvFile { path, key } => (
                    ValueSource::PolicyEnvFile {
                        path: expand_path(path, base_dir, home),
                        key: key.clone(),
                    },
                    None,
                ),
                SecretSource::Keychain { service, account } => (
                    ValueSource::Keychain {
                        service: service.clone(),
                        account: account.clone(),
                    },
                    None,
                ),
                SecretSource::Env { var } => (
                    ValueSource::ParentEnv { var: var.clone() },
                    Some(required(env, var, &secret.name)?),
                ),
            };
            values.insert(secret.name.clone(), (source, value));
        }
        if plan.presets {
            for name in PRESET_NAMES {
                if values.contains_key(name) {
                    continue;
                }
                if let Some(value) = env.get(name)? {
                    let source = ValueSource::ParentEnv {
                        var: name.to_string(),
                    };
                    values.insert(name.to_string(), (source, Some(value)));
                }
            }
        }

        for (name, (source, value)) in values {
            let policy_secret = policy_secrets.get(name.as_str()).copied();
            let (inject, binding) = plan.bind(cfg, policy_secret, &name);
            if let Some(value) = &value {
                check_value(&name, value, MIN_CAPTURED_LEN)?;
            }
            plan.secrets.push(PlannedSecret {
                name,
                source,
                value,
                inject,
                binding,
            });
        }
        plan.add_notices(cfg);
        Ok(plan)
    }

    fn import_dotenv(
        &mut self,
        path: &Path,
        values: &mut BTreeMap<String, (ValueSource, Option<Zeroizing<String>>)>,
    ) -> Result<()> {
        let mut file = DeclaredFile::open(path)?;
        let index = self.files.len();
        let mut names = Vec::new();
        file.read_pairs(None, |Pair { line, name, value }| {
            // The text may be the middle of a multi-line value, so it is not repeated.
            let name = name.filter(|name| check_capture_name(name).is_ok());
            let name = name.ok_or_else(|| {
                vault_error(format!(
                    "line {line} of {} has a name that cannot be captured",
                    path.display()
                ))
            })?;
            if value.as_ref().is_some_and(|value| value.is_empty()) {
                return Err(vault_error(format!(
                    "{name} in {} is empty",
                    path.display()
                )));
            }
            if values.contains_key(name) {
                return Err(TaintLockError::CliUsage(format!(
                    "{name} is set twice in the dotenv files of this session"
                )));
            }
            let value = value.ok_or_else(|| value_too_long(name))?;
            values.insert(name.to_string(), (ValueSource::Dotenv(index), Some(value)));
            names.push(name.to_string());
            Ok(())
        })?;
        file.names = names;
        self.files.push(file);
        Ok(())
    }

    /// The first binding that exists: the policy's, then a preset whose host the policy allows.
    fn bind(
        &self,
        cfg: &Config,
        policy: Option<&SecretConfig>,
        name: &str,
    ) -> (Vec<SecretInjectionRule>, BindingOrigin) {
        if let Some(secret) = policy {
            let mut inject = secret.inject.clone();
            for rule in &mut inject {
                rule.port.get_or_insert(DEFAULT_VAULT_PORT);
            }
            return (inject, BindingOrigin::Policy);
        }
        let mut rules = match self.presets {
            true => preset_rules(name),
            false => Vec::new(),
        };
        if GITHUB_NAMES.contains(&name) {
            let chosen = self.opt_ins.iter();
            rules.extend(chosen.flat_map(|opt_in| opt_in.rules(&self.git_username)));
        }
        rules.retain(|rule| cfg.egress.intercept_hosts.contains(&rule.host));
        let origin = match rules.is_empty() {
            true => BindingOrigin::WithholdOnly,
            false => BindingOrigin::Preset,
        };
        (rules, origin)
    }

    fn add_notices(&mut self, cfg: &Config) {
        let has = |name: &String| self.secrets.iter().any(|secret| secret.name == *name);
        let used_for = |name: &str| {
            let mut preset = self
                .secrets
                .iter()
                .filter(|s| s.binding != BindingOrigin::Policy);
            preset.any(|secret| secret.name == name)
        };
        let mut notices = Vec::new();
        for opt_in in &self.opt_ins {
            if !cfg
                .egress
                .intercept_hosts
                .iter()
                .any(|host| host == opt_in.host())
            {
                notices.push(format!(
                    "{opt_in} has no effect: {} is not in egress.intercept_hosts",
                    opt_in.host()
                ));
            } else if !GITHUB_NAMES.iter().any(|name| used_for(name)) {
                notices.push(format!(
                    "{opt_in} has no effect: no GITHUB_TOKEN or GH_TOKEN without a policy binding \
                     is captured"
                ));
            }
        }
        for name in self.accepted.iter().filter(|name| !has(name)) {
            notices.push(format!(
                "--vault-accept-readable {name} has no effect: it is not captured"
            ));
        }
        for name in self.tier0.iter().filter(|name| !has(name)) {
            notices.push(format!(
                "the Tier 0 consent for {name} has no effect: it is not captured"
            ));
        }
        self.notices = notices;
    }

    /// What the user should know before the session starts. Names only.
    pub fn notices(&self) -> &[String] {
        &self.notices
    }

    pub fn is_empty(&self) -> bool {
        self.secrets.is_empty()
    }

    /// Every variable that must not reach the command with its real value.
    pub(crate) fn withheld_variables(&self) -> BTreeSet<String> {
        let mut names: BTreeSet<_> = self.secrets.iter().map(|s| s.name.clone()).collect();
        names.extend(
            self.secrets
                .iter()
                .filter_map(|secret| match &secret.source {
                    ValueSource::ParentEnv { var } => Some(var.clone()),
                    _ => None,
                }),
        );
        names
    }

    /// SHA-256 of the canonical JSON of everything that decides where a credential may be used.
    pub fn binding_sha256(&self) -> Result<String> {
        let secrets: Vec<_> = self
            .secrets
            .iter()
            .map(|secret| {
                json!({
                    "name": secret.name,
                    "binding": secret.binding.as_str(),
                    "rules": secret.inject,
                })
            })
            .collect();
        let opt_ins: Vec<_> = self.opt_ins.iter().map(PresetOptIn::to_string).collect();
        let body = json!({
            "secrets": secrets,
            "presets": self.presets,
            "preset_opt_in": opt_ins,
            "git_username": self.git_username,
            "tier0_credentials": self.tier0,
            "accepted_readable": self.accepted,
        });
        Ok(sha256_hex(canonical_json_string(&body)?.as_bytes()))
    }

    /// Refuse a keychain value that a command in the session could ask for itself.
    pub fn check_keychain(&self, compose: bool) -> Result<()> {
        let mut keychain = self
            .secrets
            .iter()
            .filter(|secret| matches!(secret.source, ValueSource::Keychain { .. }));
        // The namespace box has no path to the service. Nothing else here keeps a socket away.
        let hidden = compose && cfg!(target_os = "linux");
        match keychain.find(|secret| !hidden && !self.accepted.contains(&secret.name)) {
            Some(secret) => Err(vault_error(format!(
                "--vault cannot protect {name}: a command in this session may be able to ask the \
                 keychain for it. Capture it with --vault-env {name}, or pass \
                 --vault-accept-readable {name} to continue without protection for that copy.",
                name = secret.name
            ))),
            None => Ok(()),
        }
    }

    /// Names, sources and bindings, for `--vault-plan`. No value and no token.
    pub fn render(&self, cfg: &Config) -> String {
        let mut out = String::from("Vault plan. Names only: no value and no token is shown.\n");
        if self.secrets.is_empty() {
            out.push_str("  nothing to capture\n");
        }
        for secret in &self.secrets {
            let name = &secret.name;
            let from = secret.source.describe();
            out.push_str(&format!(
                "  {name}: from {from}, binding {}\n",
                secret.binding.as_str()
            ));
            if secret.inject.is_empty() {
                out.push_str(&format!(
                    "    withheld: no request can use it. To allow one, add a secrets: entry named \
                     {name} to the policy.\n"
                ));
            }
            for rule in &secret.inject {
                out.push_str(&format!("    {}\n", describe_rule(rule)));
            }
            let model_host = |rule: &SecretInjectionRule| cfg.egress.llm_hosts.contains(&rule.host);
            if secret.inject.iter().any(model_host) {
                match self.tier0.contains(name) {
                    true => out.push_str(
                        "    may be used for the model host after untrusted content was read\n",
                    ),
                    false => out.push_str(&format!(
                        "    needs --vault-tier0-credential {name} to be used for the model host \
                         after untrusted content was read\n"
                    )),
                }
            }
            if self.accepted.contains(name) {
                out.push_str("    accepted as readable: the vault guarantees do not apply to it\n");
            }
        }
        for notice in &self.notices {
            out.push_str(&format!("  note: {notice}\n"));
        }
        out.push_str(
            "Token format: tlk_phantom_ and 40 hexadecimal digits, new for each name and session.\n\
             A GET to a host outside taint.trusted_read_hosts marks the session as having read\n\
             untrusted content. Each later use of a credential then follows\n\
             taint.on_untrusted_read.external_write: refused under deny, asked about under prompt.\n",
        );
        out
    }

    /// Read what is still to be read and put everything under the vault's control.
    fn load(mut self, backend: &dyn SecretBackend) -> Result<LoadedVault> {
        let mut items = Vec::with_capacity(self.secrets.len());
        let mut warnings = Vec::new();
        for secret in &mut self.secrets {
            let (value, origin, floor) = match &secret.source {
                ValueSource::ParentEnv { .. } => (
                    secret.value.take(),
                    SecretOrigin::ParentEnv,
                    MIN_CAPTURED_LEN,
                ),
                ValueSource::Dotenv(_) => (
                    secret.value.take(),
                    SecretOrigin::DotenvImport,
                    MIN_CAPTURED_LEN,
                ),
                ValueSource::PolicyEnvFile { path, key } => {
                    let mut file = DeclaredFile::open(path)?;
                    let mut found = None;
                    file.read_pairs(Some(key), |pair| {
                        found = Some(pair.value.ok_or_else(|| value_too_long(&secret.name))?);
                        Ok(())
                    })?;
                    file.names.push(secret.name.clone());
                    self.files.push(file);
                    let value = require_env_value(key, found)?;
                    (Some(value), SecretOrigin::EnvFile, MIN_POLICY_LEN)
                }
                ValueSource::Keychain { service, account } => {
                    let value = backend.read_keychain(service, account)?;
                    (Some(value), SecretOrigin::Keychain, MIN_POLICY_LEN)
                }
            };
            let value = value
                .ok_or_else(|| vault_error(format!("{} has no value any more", secret.name)))?;
            check_value(&secret.name, &value, floor)?;
            if value.len() < GUESSABLE_LEN {
                warnings.push(format!(
                    "the value of {} is shorter than {GUESSABLE_LEN} bytes, so a program in the \
                     session could confirm a guess of it",
                    secret.name
                ));
            }
            items.push(VaultItem {
                name: secret.name.clone(),
                value,
                inject: std::mem::take(&mut secret.inject),
                origin,
            });
        }
        for file in &self.files {
            file.recheck()?;
        }
        Ok(LoadedVault {
            vault: SecretVault::from_items(items, TokenFormat::Phantom)?,
            files: self.files,
            warnings,
        })
    }
}

fn required(env: &dyn EnvSource, var: &str, name: &str) -> Result<Zeroizing<String>> {
    env.get(var)?.ok_or_else(|| {
        let what = match var == name {
            true => String::new(),
            false => format!(", the source of {name},"),
        };
        TaintLockError::CliUsage(format!(
            "the environment variable {var}{what} is not set or is empty"
        ))
    })
}

fn value_too_long(name: &str) -> TaintLockError {
    vault_error(format!(
        "the value of {name} is longer than 8 KiB, so it cannot be vaulted"
    ))
}

fn check_value(name: &str, value: &str, floor: usize) -> Result<()> {
    let fail = |what: &str| Err(vault_error(format!("the value of {name} {what}")));
    if value.starts_with(PHANTOM_PREFIX) || value.starts_with(HANDLE_PREFIX) {
        return fail("is a token of another TaintLock session; start this one outside it");
    }
    if value.len() < floor {
        return fail(&format!(
            "is shorter than {floor} bytes, so it cannot be vaulted"
        ));
    }
    if value.len() > MAX_VALUE_LEN {
        return Err(value_too_long(name));
    }
    if value.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
        return fail("has a line break or a NUL byte, so it cannot be vaulted");
    }
    Ok(())
}

fn describe_rule(rule: &SecretInjectionRule) -> String {
    let position = match rule.scheme {
        InjectScheme::Header => format!(
            "{}: {}<token>",
            rule.header,
            rule.prefix.as_deref().unwrap_or("")
        ),
        InjectScheme::BasicPassword => format!(
            "{}: Basic {}:<token>",
            rule.header,
            rule.basic_username.as_deref().unwrap_or("<any user>")
        ),
    };
    format!(
        "{} https://{}:{}{} with {position}",
        rule.methods.join(", "),
        rule.host,
        rule.port.unwrap_or(DEFAULT_VAULT_PORT),
        rule.path_prefix
    )
}

/// The vault of a session and the files its values came from.
struct LoadedVault {
    vault: SecretVault,
    files: Vec<DeclaredFile>,
    warnings: Vec<String>,
}

/// A vault session that is being started.
pub(crate) struct VaultSession {
    pub vault: Arc<SecretVault>,
    /// Variables that must not reach the command with their real value.
    pub withheld: BTreeSet<String>,
    pub record: VaultRecord,
    files: Vec<DeclaredFile>,
}

impl VaultSession {
    /// Load every value, then make sure that none is also in a variable or an argument that stays.
    pub fn load(plan: VaultPlan, backend: &dyn SecretBackend, command: &[String]) -> Result<Self> {
        let withheld = plan.withheld_variables();
        let accepted = plan.accepted.clone();
        let tier0 = plan.tier0.clone();
        let binding_sha256 = plan.binding_sha256()?;
        for notice in plan.notices() {
            eprintln!("taintlock warning: {notice}");
        }
        let loaded = plan.load(backend)?;
        for warning in &loaded.warnings {
            eprintln!("taintlock warning: {warning}");
        }
        let rules = loaded.vault.scrub_rules();
        check_aliases(&rules, &withheld, env::vars_os(), typed_arguments())?;
        check_aliases(&rules, &withheld, [], command.iter().map(OsString::from))?;
        Ok(Self {
            record: VaultRecord {
                captured: loaded.vault.secret_count(),
                withhold_only: loaded.vault.withhold_only_count(),
                accepted,
                tier0,
                binding_sha256,
                scan: ScanReport::default(),
            },
            vault: Arc::new(loaded.vault),
            withheld,
            files: loaded.files,
        })
    }

    /// The files that values were read from.
    pub fn sources(&self) -> Vec<PathBuf> {
        self.files
            .iter()
            .map(|file| file.canonical.clone())
            .collect()
    }

    /// Refuse a vaulted value that the command could read from a file it was loaded from, or from a
    /// copy in the workspace.
    pub fn check_exposure(&mut self, readable: &Readable, workspace: &Path) -> Result<()> {
        let accepted = &self.record.accepted;
        check_declared(&self.files, readable, accepted)?;
        let values = self.vault.values();
        let rules =
            ScrubRuleSet::from_secrets(values.filter(|(name, _)| !accepted.contains(*name)));
        self.record.scan = scan_workspace(workspace, readable, &rules)?;
        if let Some(notice) = self.record.scan.notice() {
            eprintln!("taintlock warning: {notice}");
        }
        Ok(())
    }
}

/// Shows an approval request without the secrets and tokens of a vault session in it.
pub(crate) struct ScrubbedGate {
    inner: Arc<dyn ApprovalGate>,
    rules: [Arc<ScrubRuleSet>; 2],
}

impl ScrubbedGate {
    pub fn new(inner: Arc<dyn ApprovalGate>, vault: &SecretVault) -> Self {
        Self {
            inner,
            rules: [vault.scrub_rules(), vault.token_rules()],
        }
    }

    fn clean(&self, text: &str) -> String {
        let mut text = text.to_string();
        for rules in &self.rules {
            text = rules.scrub_str(&text).0;
        }
        text
    }
}

impl ApprovalGate for ScrubbedGate {
    fn request_approval(
        &self,
        action: &SinkAction,
        action_sha256: &str,
        snapshot: &TaintSnapshot,
    ) -> ApprovalDecision {
        self.request_approval_with_preview(action, action_sha256, snapshot, None)
    }

    fn request_approval_with_preview(
        &self,
        action: &SinkAction,
        action_sha256: &str,
        snapshot: &TaintSnapshot,
        preview: Option<&ApprovalPreview>,
    ) -> ApprovalDecision {
        let action = SinkAction {
            target: self.clean(&action.target),
            method: self.clean(&action.method),
            path: self.clean(&action.path),
            summary: self.clean(&action.summary),
            ..action.clone()
        };
        let mut snapshot = snapshot.clone();
        for source in &mut snapshot.sources {
            source.source = self.clean(&source.source);
        }
        let inner = &self.inner;
        inner.request_approval_with_preview(&action, action_sha256, &snapshot, preview)
    }

    fn pending_hold(&self) -> Option<&PendingHoldGate> {
        self.inner.pending_hold()
    }
}

/// What the confinement of a session lets the command read.
pub(crate) enum Readable<'a> {
    /// Nothing but these directories and files.
    Within(Vec<PathBuf>),
    /// Everything but these.
    Except(&'a [PathBuf]),
    Box(&'a BoxSpec),
}

impl<'a> Readable<'a> {
    /// The readable set under Landlock or Seatbelt.
    pub fn platform(spec: &'a SandboxSpec, launcher: &Path) -> Self {
        if !cfg!(target_os = "linux") {
            return Self::Except(&spec.deny_read);
        }
        let mut roots: Vec<_> = LINUX_SYSTEM_READ_ROOTS.iter().map(PathBuf::from).collect();
        roots.extend([
            spec.workspace.clone(),
            spec.tmpdir.clone(),
            spec.ca_pem_path.clone(),
            launcher.to_path_buf(),
        ]);
        roots.extend(spec.extra_read_files.iter().cloned());
        roots.extend(spec.allow_oauth_paths.iter().cloned());
        roots.extend(spec.claude_config_dir.iter().cloned());
        Self::Within(
            roots
                .iter()
                .map(|root| resolve_canonical_path(root))
                .collect(),
        )
    }

    fn can_read(&self, path: &Path) -> bool {
        match self {
            Self::Within(roots) => {
                roots.iter().any(|root| path.starts_with(root)) || is_below_mounted(path, roots)
            }
            Self::Except(denied) => !denied.iter().any(|entry| path.starts_with(entry)),
            Self::Box(spec) => spec.shows(path) && !spec.is_masked(path),
        }
    }
}

/// Whether `path` lies below one of `roots` through another mount of the same directory.
fn is_below_mounted(path: &Path, roots: &[PathBuf]) -> bool {
    let identity = |path: &Path| fs::metadata(path).ok().map(|meta| (meta.dev(), meta.ino()));
    let roots: BTreeSet<_> = roots.iter().filter_map(|root| identity(root)).collect();
    let mut above = path.ancestors().filter_map(identity);
    above.any(|directory| roots.contains(&directory))
}

/// What the search of the workspace left out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ScanReport {
    pub files: usize,
    pub directories: usize,
    pub oversize: usize,
}

impl ScanReport {
    pub fn is_incomplete(&self) -> bool {
        *self != Self::default()
    }

    pub fn notice(&self) -> Option<String> {
        self.is_incomplete().then(|| {
            format!(
                "scan incomplete: {} files, {} directories and {} files over 1 MiB in the \
                 workspace were not searched for copies of vaulted values",
                self.files, self.directories, self.oversize
            )
        })
    }
}

fn check_declared(
    files: &[DeclaredFile],
    readable: &Readable,
    accepted: &BTreeSet<String>,
) -> Result<()> {
    for file in files {
        file.recheck()?;
        let Some(name) = file.names.iter().find(|name| !accepted.contains(*name)) else {
            continue;
        };
        if readable.can_read(&file.canonical) {
            return Err(exposed(name, &file.path));
        }
        if file.has_other_names() {
            return Err(vault_error(format!(
                "--vault cannot protect {name}: {} has more than one name, so the command may be \
                 able to read it. Use a file with one name, or pass --vault-accept-readable {name} \
                 to continue without protection for that copy.",
                file.path.display()
            )));
        }
    }
    Ok(())
}

fn exposed(name: &str, path: &Path) -> TaintLockError {
    vault_error(format!(
        "--vault cannot protect {name}: its value is in a file the command can read ({}). Move the \
         file outside the workspace, or pass --vault-accept-readable {name} to continue without \
         protection for that copy.",
        path.display()
    ))
}

/// Search small files near the top of the workspace for copies of vaulted values.
fn scan_workspace(root: &Path, readable: &Readable, rules: &ScrubRuleSet) -> Result<ScanReport> {
    let mut report = ScanReport::default();
    if rules.is_empty() {
        return Ok(report);
    }
    let mut seen = 0;
    let mut level = vec![root.to_path_buf()];
    for depth in 1..=SCAN_DEPTH {
        let mut next = Vec::new();
        for directory in &level {
            let Ok(entries) = fs::read_dir(directory) else {
                report.directories += 1;
                continue;
            };
            let mut paths: Vec<_> = entries.flatten().map(|entry| entry.path()).collect();
            paths.sort();
            for path in paths {
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    report.files += 1;
                    continue;
                };
                let skipped = path
                    .file_name()
                    .and_then(OsStr::to_str)
                    .is_some_and(|name| SCAN_SKIPPED_DIRS.contains(&name));
                if meta.is_dir() && skipped {
                    if path.ends_with(".git") {
                        scan_file(&path.join("config"), readable, rules, &mut report)?;
                    }
                    continue;
                }
                seen += 1;
                if seen > SCAN_ENTRIES || (meta.is_dir() && depth == SCAN_DEPTH) {
                    match meta.is_dir() {
                        true => report.directories += 1,
                        false => report.files += 1,
                    }
                } else if meta.is_dir() {
                    next.push(path);
                } else if meta.is_file() {
                    scan_file(&path, readable, rules, &mut report)?;
                }
            }
        }
        level = next;
    }
    Ok(report)
}

fn scan_file(
    path: &Path,
    readable: &Readable,
    rules: &ScrubRuleSet,
    report: &mut ScanReport,
) -> Result<()> {
    let plain = fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file());
    if !plain || !readable.can_read(path) {
        return Ok(());
    }
    let open = OpenOptions::new()
        .read(true)
        .custom_flags((OFlag::O_NONBLOCK | OFlag::O_NOFOLLOW).bits())
        .open(path);
    let mut bytes = Zeroizing::new(Vec::new());
    let limit = SCAN_FILE_BYTES + 1;
    match open.and_then(|file| file.take(limit).read_to_end(&mut bytes)) {
        Err(_) => report.files += 1,
        Ok(_) if bytes.len() as u64 > SCAN_FILE_BYTES => report.oversize += 1,
        Ok(_) => {
            if let Some(name) = rules.first_match(&bytes) {
                return Err(exposed(name, path));
            }
        }
    }
    Ok(())
}

/// Refuse when a protected value is also in another variable or in an argument, where the command
/// or the process list would show it.
pub(crate) fn check_aliases<E, A>(
    rules: &ScrubRuleSet,
    withheld: &BTreeSet<String>,
    env: E,
    arguments: A,
) -> Result<()>
where
    E: IntoIterator<Item = (OsString, OsString)>,
    A: IntoIterator<Item = OsString>,
{
    use std::os::unix::ffi::OsStrExt;
    for (variable, value) in env {
        let variable = variable.to_string_lossy();
        if withheld.contains(variable.as_ref()) {
            continue;
        }
        if let Some(name) = rules.first_match(value.as_bytes()) {
            return Err(vault_error(format!(
                "--vault cannot protect {name}: the same value is also in {variable}. Capture \
                 {variable} as well, or unset it."
            )));
        }
    }
    for (index, argument) in arguments.into_iter().enumerate() {
        if let Some(name) = rules.first_match(argument.as_bytes()) {
            return Err(vault_error(format!(
                "--vault cannot protect {name}: the same value is also in argument {index} of the \
                 command line. Remove it there."
            )));
        }
    }
    Ok(())
}

/// The arguments of this process as they were typed, without those of [`EXEC_SUBCOMMAND`].
pub(crate) fn typed_arguments() -> Vec<OsString> {
    let mut arguments: Vec<_> = env::args_os().collect();
    if arguments
        .get(1)
        .is_some_and(|argument| argument == EXEC_SUBCOMMAND)
    {
        if let Some(end) = arguments.iter().position(|argument| argument == "--") {
            arguments.drain(1..=end);
        }
    }
    arguments
}

const HANDOFF_MAGIC: &[u8; 8] = b"TLVAULT1";

/// What a vault session hands to itself across `exec`.
pub(crate) struct Handoff {
    pub policy_sha256: String,
    pub binding_sha256: String,
    pub env: SealedEnv,
}

impl Handoff {
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut parts: Vec<&str> = vec![&self.policy_sha256, &self.binding_sha256];
        for (name, value) in &self.env.0 {
            parts.extend([name.as_str(), value.as_str()]);
        }
        let size = HANDOFF_MAGIC.len() + parts.iter().map(|part| 4 + part.len()).sum::<usize>();
        if size > MAX_HANDOFF_BYTES {
            return Err(vault_error(
                "the captured values are over 1 MiB in all".to_string(),
            ));
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(size));
        bytes.extend_from_slice(HANDOFF_MAGIC);
        for part in parts {
            bytes.extend_from_slice(&(part.len() as u32).to_be_bytes());
            bytes.extend_from_slice(part.as_bytes());
        }
        Ok(bytes)
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let malformed = || vault_error("the handoff is malformed".to_string());
        let mut rest = bytes.strip_prefix(HANDOFF_MAGIC).ok_or_else(malformed)?;
        let mut parts = Vec::new();
        while !rest.is_empty() {
            let (size, tail) = rest.split_first_chunk::<4>().ok_or_else(malformed)?;
            let size = u32::from_be_bytes(*size) as usize;
            let (part, tail) = tail.split_at_checked(size).ok_or_else(malformed)?;
            parts.push(std::str::from_utf8(part).map_err(|_| malformed())?);
            rest = tail;
        }
        let [policy, binding, pairs @ ..] = parts.as_slice() else {
            return Err(malformed());
        };
        let pairs = pairs.chunks(2).map(|pair| match pair {
            [name, value] => Ok((name.to_string(), Zeroizing::new(value.to_string()))),
            _ => Err(malformed()),
        });
        Ok(Self {
            policy_sha256: policy.to_string(),
            binding_sha256: binding.to_string(),
            env: SealedEnv(pairs.collect::<Result<_>>()?),
        })
    }
}

/// Put `bytes` into a file that has no name, readable from its start.
fn write_handoff(directory: &Path, bytes: &[u8]) -> Result<File> {
    let path = directory.join(format!("tl-{}", mint_random_hex_token(16)?.as_str()));
    let fail = |err| TaintLockError::io(&path, err);
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(fail)?;
    fs::remove_file(&path).map_err(fail)?;
    fill_handoff(&mut file, bytes)?;
    Ok(file)
}

fn fill_handoff(file: &mut File, bytes: &[u8]) -> Result<()> {
    file.write_all(bytes)
        .and_then(|()| file.flush())
        .map_err(TaintLockError::io_no_path)?;
    let written = file.metadata().map_err(TaintLockError::io_no_path)?.len();
    if written != bytes.len() as u64 {
        return Err(vault_error(
            "the handoff was not written in full".to_string(),
        ));
    }
    lseek(file.as_raw_fd(), 0, Whence::SeekSet).map_err(errno)?;
    Ok(())
}

fn errno(err: nix::errno::Errno) -> TaintLockError {
    TaintLockError::io_no_path(err.into())
}

/// Replace this process by one that has no vaulted value in its environment. It returns only if
/// that failed.
pub fn seal_and_reexec(
    plan: &VaultPlan,
    policy_sha256: &str,
    exe: &Path,
    arguments: &[OsString],
) -> Result<Infallible> {
    let values = plan
        .secrets
        .iter()
        .filter_map(|secret| match &secret.source {
            ValueSource::ParentEnv { var } => Some((var.clone(), secret.value.clone()?)),
            _ => None,
        });
    let handoff = Handoff {
        policy_sha256: policy_sha256.to_string(),
        binding_sha256: plan.binding_sha256()?,
        env: SealedEnv::new(values),
    };
    let withheld = plan.withheld_variables();
    let env_values = handoff.env.0.iter();
    let rules = ScrubRuleSet::from_secrets(env_values.map(|(k, v)| (k.as_str(), v.as_str())));
    check_aliases(&rules, &withheld, env::vars_os(), arguments.iter().cloned())?;
    drop(rules);

    let file = write_handoff(&env::temp_dir(), &handoff.encode()?)?;
    drop(handoff);
    let fd = file.as_raw_fd();
    fcntl(fd, FcntlArg::F_SETFD(FdFlag::empty())).map_err(errno)?;
    let mut command = Command::new(exe);
    command
        .args([EXEC_SUBCOMMAND, "--handoff-fd"])
        .arg(fd.to_string())
        .arg("--")
        .args(arguments.iter().skip(1));
    for name in &withheld {
        command.env_remove(name);
    }
    let err = command.exec();
    drop(file);
    Err(TaintLockError::io(exe, err))
}

/// Take over the values of a session from descriptor `fd`, which must be a file without a name that
/// only `owner` can read.
pub(crate) fn read_handoff(fd: RawFd, owner: u32) -> Result<Handoff> {
    if fd <= 2 {
        return Err(vault_error(
            "the handoff descriptor is not valid".to_string(),
        ));
    }
    fcntl(fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC)).map_err(errno)?;
    let handoff = take_handoff(fd, owner);
    let closed = close(fd).map_err(errno);
    let handoff = handoff?;
    closed?;
    Ok(handoff)
}

// The widths of these fields differ between the supported platforms.
#[allow(clippy::unnecessary_cast)]
fn take_handoff(fd: RawFd, owner: u32) -> Result<Handoff> {
    let meta = fstat(fd).map_err(errno)?;
    let regular = meta.st_mode as u32 & 0o170_000 == 0o100_000;
    let private = meta.st_mode as u32 & 0o7777 == 0o600 && meta.st_uid == owner;
    let size = usize::try_from(meta.st_size).unwrap_or(usize::MAX);
    if !regular || !private || meta.st_nlink as u64 != 0 || size > MAX_HANDOFF_BYTES {
        return Err(vault_error(
            "the handoff descriptor is not a private file without a name".to_string(),
        ));
    }
    let mut bytes = Zeroizing::new(vec![0u8; size]);
    let mut filled = 0;
    while filled < size {
        match read(fd, &mut bytes[filled..]).map_err(errno)? {
            0 => return Err(vault_error("the handoff is cut off".to_string())),
            count => filled += count,
        }
    }
    // The blocks may stay on a disk once the file is gone. This is no promise that they do not.
    if lseek(fd, 0, Whence::SeekSet).is_ok() {
        let zeros = vec![0u8; size];
        let mut wiped = 0;
        while let Ok(count @ 1..) = write(fd, &zeros[wiped..]) {
            wiped += count;
        }
    }
    Handoff::decode(&bytes)
}

/// The `vault` object of the `session_start` record. Names and counts only.
pub(crate) struct VaultRecord {
    pub captured: usize,
    pub withhold_only: usize,
    pub accepted: BTreeSet<String>,
    pub tier0: BTreeSet<String>,
    pub binding_sha256: String,
    pub scan: ScanReport,
}

impl VaultRecord {
    pub fn details(&self) -> Value {
        json!({
            "mode": "phantom",
            "captured": self.captured,
            "withhold_only": self.withhold_only,
            "accepted_readable": self.accepted,
            "tier0_credentials": self.tier0,
            "binding_sha256": self.binding_sha256,
            "scan_incomplete": self.scan.is_incomplete(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{HostSecretBackend, RequestPlan, RequestView};

    const VALUE: &str = "fixture-value-0001";

    fn policy(extra: &str) -> Config {
        let base = crate::config::vault_tests::BASE;
        Config::from_yaml_str(&format!("{base}{extra}")).unwrap()
    }

    fn sealed(names: &[&str]) -> SealedEnv {
        let value = |name: &str| Zeroizing::new(format!("{VALUE}-{name}"));
        SealedEnv::new(names.iter().map(|name| (name.to_string(), value(name))))
    }

    fn plan(cfg: &Config, options: &VaultRunOptions, names: &[&str]) -> Result<VaultPlan> {
        let root = Path::new("/nonexistent");
        VaultPlan::resolve(cfg, options, &sealed(names), root, root)
    }

    fn opted(presets: &[&str]) -> VaultRunOptions {
        VaultRunOptions {
            preset_opt_in: presets.iter().map(|preset| preset.to_string()).collect(),
            ..VaultRunOptions::default()
        }
    }

    fn load(plan: VaultPlan) -> SecretVault {
        plan.load(&HostSecretBackend::new("/nonexistent"))
            .unwrap()
            .vault
    }

    /// Whether the token of `name` is swapped in a request with the header `value`, in which `<t>`
    /// stands for it.
    fn swaps(vault: &SecretVault, method: &str, url: &str, value: &str) -> bool {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        let token = vault.handle_for("GITHUB_TOKEN").unwrap();
        let mut value = value.replace("<t>", token);
        if let Some(plain) = value.strip_prefix("Basic ") {
            value = format!("Basic {}", STANDARD.encode(plain));
        }
        let (host, target) = url.split_at(url.find('/').unwrap());
        let (host, port) = host.split_once(':').unwrap_or((host, "443"));
        let planned = vault.plan_request(&RequestView {
            host,
            port: Some(port.parse().unwrap()),
            method,
            target,
            headers: &[("Authorization".to_string(), value)],
            body: b"",
            llm_host: false,
        });
        planned.is_ok_and(|plan: RequestPlan| plan.swaps().len() == 1)
    }

    #[test]
    fn u10_a_policy_entry_beats_a_preset_and_a_preset_needs_its_host() {
        let own = "secrets:\n  - name: GITHUB_TOKEN\n    source: {type: env, var: MINE}\n    \
                   inject:\n      - {host: api.github.com, methods: [PUT], path_prefix: /own/, \
                   header: Authorization}\n";
        let cfg = policy(own);
        let names = [
            "GITHUB_TOKEN",
            "MINE",
            "ANTHROPIC_API_KEY",
            "AWS_SESSION_TOKEN",
        ];
        let found = plan(&cfg, &VaultRunOptions::default(), &names).unwrap();
        let of = |name: &str| found.secrets.iter().find(|s| s.name == name).unwrap();
        assert_eq!(of("GITHUB_TOKEN").binding, BindingOrigin::Policy);
        assert_eq!(of("GITHUB_TOKEN").inject.len(), 1);
        assert_eq!(of("GITHUB_TOKEN").inject[0].port, Some(443));
        assert_eq!(of("AWS_SESSION_TOKEN").binding, BindingOrigin::WithholdOnly);
        // The variable that the value came from is withheld too.
        assert!(found.withheld_variables().contains("MINE"));
        let text = format!("{}-MINE", VALUE);
        assert_eq!(of("GITHUB_TOKEN").value.as_deref(), Some(&text));

        let mut cfg = policy("");
        cfg.egress
            .intercept_hosts
            .retain(|host| host != "api.github.com");
        let found = plan(&cfg, &VaultRunOptions::default(), &["GITHUB_TOKEN"]).unwrap();
        assert_eq!(found.secrets[0].binding, BindingOrigin::WithholdOnly);
    }

    #[test]
    fn w3_w4_the_github_presets_cover_what_they_say_and_no_more() {
        let cfg = policy("");
        let vault =
            |presets: &[&str]| load(plan(&cfg, &opted(presets), &["GITHUB_TOKEN"]).unwrap());
        let read = vault(&[]);
        for value in ["Bearer <t>", "token <t>"] {
            assert!(swaps(&read, "GET", "api.github.com/user", value));
            assert!(swaps(&read, "HEAD", "api.github.com/repos/o/r", value));
            assert!(!swaps(
                &read,
                "POST",
                "api.github.com/repos/o/r/issues",
                value
            ));
            assert!(!swaps(&read, "GET", "api.github.com:8443/user", value));
            assert!(!swaps(&read, "GET", "github.com/o/r", value));
        }
        assert!(!swaps(&read, "GET", "api.github.com/user", "<t>"));

        let one = vault(&["github-api-write=o/r"]);
        let all = vault(&["github-api-write=*"]);
        for method in ["POST", "PATCH", "PUT", "DELETE"] {
            for (path, scoped) in [
                ("/repos/o/r/issues", true),
                ("/repos/o/r2/issues", false),
                ("/repos/o/r", false),
                ("/graphql", false),
            ] {
                let url = format!("api.github.com{path}");
                assert_eq!(
                    swaps(&one, method, &url, "token <t>"),
                    scoped,
                    "{method} {path}"
                );
                assert!(swaps(&all, method, &url, "token <t>"));
            }
        }
    }

    #[test]
    fn w5_the_git_preset_needs_its_repository_and_user() {
        let cfg = policy("");
        let mut options = opted(&["github-git-basic=o/r"]);
        let vault = load(plan(&cfg, &options, &["GITHUB_TOKEN"]).unwrap());
        let refs = "github.com/o/r.git/info/refs";
        assert!(swaps(&vault, "GET", refs, "Basic x-access-token:<t>"));
        assert!(swaps(
            &vault,
            "POST",
            "github.com/o/r/git-upload-pack",
            "Basic x-access-token:<t>"
        ));
        for (method, url, value) in [
            ("GET", refs, "Basic me:<t>"),
            ("GET", refs, "Bearer <t>"),
            ("PUT", refs, "Basic x-access-token:<t>"),
            (
                "GET",
                "github.com/o/r2.git/info/refs",
                "Basic x-access-token:<t>",
            ),
            (
                "GET",
                "github.com/o/r.gitx/info/refs",
                "Basic x-access-token:<t>",
            ),
            ("GET", "api.github.com/user", "Basic x-access-token:<t>"),
        ] {
            assert!(!swaps(&vault, method, url, value), "{method} {url} {value}");
        }
        options.git_username = Some("me".to_string());
        let vault = load(plan(&cfg, &options, &["GITHUB_TOKEN"]).unwrap());
        assert!(swaps(&vault, "GET", refs, "Basic me:<t>"));
        assert!(!swaps(&vault, "GET", refs, "Basic x-access-token:<t>"));

        for bad in [
            "github-git-basic=*",
            "github-git-basic",
            "github-api-write=",
            "github-api-write=o",
            "github-api-write=o/r/x",
            "github-api-write=../r",
            "github-api-write=o/..",
            "github-api-read=o/r",
        ] {
            assert!(PresetOptIn::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn w2_every_preset_passes_the_checks_of_a_policy() {
        for name in PRESET_NAMES {
            let rules = preset_rules(name);
            assert_eq!(rules.is_empty(), name.starts_with("AWS_"), "{name}");
            let mut cfg = policy("");
            let hosts = rules.iter().map(|rule| rule.host.clone());
            cfg.egress
                .intercept_hosts
                .extend(hosts.collect::<BTreeSet<_>>());
            cfg.egress.intercept_hosts.sort();
            cfg.egress.intercept_hosts.dedup();
            cfg.egress.tunnel_hosts.clear();
            if rules.is_empty() {
                continue;
            }
            cfg.secrets = vec![SecretConfig {
                name: name.to_string(),
                source: SecretSource::Env {
                    var: name.to_string(),
                },
                inject: rules,
            }];
            let yaml = serde_yaml::to_string(&cfg).unwrap();
            Config::from_yaml_str(&yaml).unwrap();
        }
    }

    #[test]
    fn a_name_is_captured_from_one_source() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("keys.env");
        fs::write(
            &file,
            "# keys\nexport KEY='fixture-value-0002'\nOTHER=fixture-value-0003\n",
        )
        .unwrap();
        let cfg = policy("");
        let mut options = VaultRunOptions {
            env_files: vec![file.clone()],
            captures: vec!["MORE".to_string(), "MORE".to_string()],
            ..VaultRunOptions::default()
        };
        let found = plan(&cfg, &options, &["MORE", "KEY"]).unwrap();
        let names: Vec<_> = found.secrets.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["KEY", "MORE", "OTHER"]);
        assert_eq!(
            found.secrets[0].value.as_deref().unwrap(),
            "fixture-value-0002"
        );

        options.captures = vec!["KEY".to_string()];
        let error = plan(&cfg, &options, &["KEY"]).unwrap_err().to_string();
        assert!(error.contains("KEY is captured twice"), "{error}");
        for text in [
            "A-B=fixture-value-0002\n",
            "KEY=\n",
            "KEY=short\n",
            "PATH=fixture-value\n",
        ] {
            fs::write(&file, text).unwrap();
            options.captures.clear();
            let error = plan(&cfg, &options, &[]).unwrap_err().to_string();
            assert!(!error.contains("fixture-value"), "{error}");
        }
    }

    #[test]
    fn u13_a_token_is_no_value_whatever_its_source() {
        for prefix in [PHANTOM_PREFIX, HANDLE_PREFIX] {
            let token = format!("{prefix}{}", "0".repeat(40));
            for floor in [MIN_CAPTURED_LEN, MIN_POLICY_LEN] {
                let error = check_value("KEY", &token, floor).unwrap_err().to_string();
                assert!(error.contains("KEY") && !error.contains(&token), "{error}");
            }
        }
        for bad in [
            "short",
            "fixture\nvalue",
            "fixture\0value",
            &"x".repeat(MAX_VALUE_LEN + 1),
        ] {
            assert!(check_value("KEY", bad, MIN_CAPTURED_LEN).is_err());
        }
        check_value("KEY", &"x".repeat(MAX_VALUE_LEN), MIN_CAPTURED_LEN).unwrap();
    }

    #[test]
    fn e13_reserved_names_are_refused() {
        for name in PROXY_ENV_VARS.iter().chain(CHILD_CA_ENV_VARS) {
            assert!(check_capture_name(name).is_err(), "{name}");
        }
        for name in [
            "PATH",
            "HOME",
            "TMPDIR",
            CONFIG_DIR_ENV,
            "TAINTLOCK_IPC_TOKEN",
            "",
            "1A",
        ] {
            assert!(check_capture_name(name).is_err(), "{name}");
        }
        assert!(check_capture_name(&"A".repeat(65)).is_err());
        for name in ["_", "lower", "A1_b"] {
            check_capture_name(name).unwrap();
        }
    }

    #[test]
    fn k1_a_keychain_value_is_kept_only_from_a_box_or_by_consent() {
        let cfg = policy(
            "secrets:\n  - name: KEY\n    source: {type: keychain, service: a, account: b}\n    \
             inject: [{host: api.github.com, methods: [GET], path_prefix: /, header: X-Key}]\n",
        );
        let found = plan(&cfg, &VaultRunOptions::default(), &[]).unwrap();
        assert!(found.check_keychain(false).is_err());
        assert_eq!(
            found.check_keychain(true).is_ok(),
            cfg!(target_os = "linux")
        );
        let options = VaultRunOptions {
            accept_readable: vec!["KEY".to_string()],
            ..VaultRunOptions::default()
        };
        plan(&cfg, &options, &[])
            .unwrap()
            .check_keychain(false)
            .unwrap();
    }

    #[test]
    fn f8_everything_the_command_can_read_counts_as_readable() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        for name in ["ws", "home", "t", "other"] {
            fs::create_dir(root.join(name)).unwrap();
        }
        let single = root.join("other/single.env");
        fs::write(&single, "").unwrap();
        let mut cfg = policy("");
        cfg.sandbox.workspace = root.join("ws").display().to_string();
        let (home, tmp) = (root.join("home"), root.join("t"));
        let unused = root.join("unused");
        let mut spec =
            SandboxSpec::from_config(&cfg, &root, &home, &tmp, 0, &unused, &unused).unwrap();
        spec.extra_read_files = vec![single.clone()];
        let readable = Readable::platform(&spec, Path::new("/nonexistent/taintlock"));
        assert!(readable.can_read(&root.join("ws/.env")));
        if cfg!(target_os = "linux") {
            assert!(readable.can_read(&single) && readable.can_read(&root.join("t/x")));
            assert!(!readable.can_read(&root.join("other/keys.env")));
            assert!(!readable.can_read(&root.join("home/.env")));
            for system in LINUX_SYSTEM_READ_ROOTS {
                let inside = resolve_canonical_path(Path::new(system)).join("keys.env");
                assert!(readable.can_read(&inside), "{system}");
            }
        } else {
            // Seatbelt reads by exception.
            assert!(readable.can_read(&root.join("other/keys.env")));
            let denied = [root.join("other")];
            assert!(!Readable::Except(&denied).can_read(&root.join("other/keys.env")));
        }
    }

    #[test]
    fn f9_a_source_must_stay_the_file_that_was_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.env");
        let nothing = Readable::Within(Vec::new());
        let open = |text: &str| {
            fs::write(&path, text).unwrap();
            let mut file = DeclaredFile::open(&path).unwrap();
            file.names.push("KEY".to_string());
            vec![file]
        };
        let none = BTreeSet::new();
        let files = open("KEY=fixture-value");
        check_declared(&files, &nothing, &none).unwrap();

        // Another name for the file could be within reach.
        let other = dir.path().join("other.env");
        fs::hard_link(&path, &other).unwrap();
        let error = check_declared(&files, &nothing, &none)
            .unwrap_err()
            .to_string();
        assert!(error.contains("more than one name"), "{error}");
        fs::remove_file(&other).unwrap();

        fs::write(&other, "KEY=another").unwrap();
        fs::rename(&other, &path).unwrap();
        let error = check_declared(&files, &nothing, &none)
            .unwrap_err()
            .to_string();
        assert!(error.contains("changed while"), "{error}");

        fs::remove_file(&path).unwrap();
        assert!(DeclaredFile::open(&path).is_err());
        assert!(DeclaredFile::open(Path::new("/dev/null")).is_err());
    }

    fn handoff(pairs: &[(&str, &str)]) -> Handoff {
        let pairs = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), Zeroizing::new(v.to_string())));
        Handoff {
            policy_sha256: "p".repeat(64),
            binding_sha256: "b".repeat(64),
            env: SealedEnv::new(pairs),
        }
    }

    /// A descriptor of its own for `file`, as the second half of a session would have it.
    fn descriptor(file: File) -> RawFd {
        use std::os::fd::IntoRawFd;
        file.into_raw_fd()
    }

    fn euid() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    #[test]
    fn e7_u12_a_large_handoff_arrives_and_never_has_a_name() {
        let dir = tempfile::tempdir().unwrap();
        let big = "x".repeat(300_000);
        let bytes = handoff(&[("KEY", VALUE), ("BIG", &big), ("EMPTY", "")])
            .encode()
            .unwrap();
        let file = write_handoff(dir.path(), &bytes).unwrap();
        let meta = file.metadata().unwrap();
        assert_eq!((meta.nlink(), meta.mode() & 0o7777), (0, 0o600));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        let again = file.try_clone().unwrap();
        let got = read_handoff(descriptor(file), euid()).unwrap();
        assert_eq!(got.policy_sha256, "p".repeat(64));
        assert_eq!(got.binding_sha256, "b".repeat(64));
        assert_eq!(got.env.get("KEY").unwrap().unwrap().as_str(), VALUE);
        assert_eq!(got.env.get("BIG").unwrap().unwrap().len(), big.len());
        assert!(got.env.get("EMPTY").unwrap().is_none());
        // The bytes are overwritten through the same descriptor.
        let mut left = Vec::new();
        let mut again = again;
        std::io::Seek::rewind(&mut again).unwrap();
        again.read_to_end(&mut left).unwrap();
        assert!(left.len() == bytes.len() && left.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn e8_a_descriptor_that_is_not_the_handoff_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let bytes = handoff(&[("KEY", VALUE)]).encode().unwrap();
        let fresh = || write_handoff(dir.path(), &bytes).unwrap();
        read_handoff(descriptor(fresh()), euid()).unwrap();
        // Another owner.
        assert!(read_handoff(descriptor(fresh()), euid() + 1).is_err());
        // Another mode.
        let file = fresh();
        file.set_permissions(fs::Permissions::from_mode(0o640))
            .unwrap();
        assert!(read_handoff(descriptor(file), euid()).is_err());
        // Too large.
        let file = fresh();
        file.set_len(MAX_HANDOFF_BYTES as u64 + 1).unwrap();
        assert!(read_handoff(descriptor(file), euid()).is_err());
        // With a name.
        let path = dir.path().join("named");
        fs::write(&path, &*bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_handoff(descriptor(File::open(&path).unwrap()), euid()).is_err());
        // Not a regular file, a pipe, and standard streams.
        assert!(read_handoff(descriptor(File::open("/dev/null").unwrap()), euid()).is_err());
        let (pipe, _writer) = std::os::unix::net::UnixStream::pair().unwrap();
        let pipe = File::from(std::os::fd::OwnedFd::from(pipe));
        assert!(read_handoff(descriptor(pipe), euid()).is_err());
        for fd in [-1, 0, 1, 2, 9_999] {
            assert!(read_handoff(fd, euid()).is_err(), "{fd}");
        }
    }

    #[test]
    fn e8_a_damaged_handoff_is_refused() {
        let good = handoff(&[("KEY", VALUE)]).encode().unwrap();
        for cut in 0..good.len() {
            // Without its last pair it is whole again, but then the value is missed later.
            let decoded = Handoff::decode(&good[..cut]);
            assert!(decoded.map_or(true, |got| got.env.0.is_empty()), "{cut}");
        }
        let mut huge = good.to_vec();
        huge[8] = 0xff;
        assert!(Handoff::decode(&huge).is_err());
        assert!(handoff(&[("KEY", &"x".repeat(MAX_HANDOFF_BYTES))])
            .encode()
            .is_err());
    }

    #[test]
    fn e9_a_failed_write_or_start_is_an_error() {
        #[cfg(target_os = "linux")]
        {
            let mut full = OpenOptions::new().write(true).open("/dev/full").unwrap();
            assert!(fill_handoff(&mut full, b"bytes").is_err());
        }
        let dir = tempfile::tempdir().unwrap();
        assert!(write_handoff(&dir.path().join("missing"), b"bytes").is_err());
        let found = plan(&policy(""), &VaultRunOptions::default(), &["GITHUB_TOKEN"]).unwrap();
        let missing = dir.path().join("taintlock");
        let error = seal_and_reexec(&found, &"0".repeat(64), &missing, &["taintlock".into()]);
        assert!(!error.unwrap_err().to_string().contains(VALUE));
    }

    #[test]
    fn e10_copies_are_found_in_any_form_and_named_without_their_value() {
        let rules = ScrubRuleSet::from_secrets([("KEY", VALUE)]);
        let withheld = BTreeSet::from(["KEY".to_string()]);
        let env = |name: &str, value: &str| vec![(OsString::from(name), OsString::from(value))];
        check_aliases(&rules, &withheld, env("KEY", VALUE), []).unwrap();
        check_aliases(&rules, &withheld, env("OTHER", "harmless"), ["run".into()]).unwrap();
        let hex: Vec<_> = VALUE.bytes().map(|byte| format!("{byte:02x}")).collect();
        for copy in [format!("a={VALUE}"), hex.concat()] {
            let error = check_aliases(&rules, &withheld, env("OTHER", &copy), []);
            let error = error.unwrap_err().to_string();
            assert!(error.contains("KEY") && error.contains("OTHER"), "{error}");
            assert!(!error.contains(VALUE), "{error}");
            let arguments = ["run".into(), OsString::from(&copy)];
            let error = check_aliases(&rules, &withheld, env("A", "b"), arguments);
            assert!(error.unwrap_err().to_string().contains("argument 1"));
        }
    }

    #[test]
    fn u11_plan_handoff_and_environment_print_no_value() {
        let found = plan(&policy(""), &VaultRunOptions::default(), &["GITHUB_TOKEN"]).unwrap();
        let text = format!(
            "{found:?} {:?} {}",
            sealed(&["KEY"]),
            found.render(&policy(""))
        );
        assert!(
            text.contains("GITHUB_TOKEN") && !text.contains(VALUE),
            "{text}"
        );
    }
}
