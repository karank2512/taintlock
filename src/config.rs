use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::compose::COMPOSE_SENSITIVE_HOME;
use crate::error::{Result, TaintLockError};
use crate::lockfile::{canonical_json_string, sha256_hex};
use crate::provenance::is_canonical_origin;

pub const SUPPORTED_CONFIG_VERSION: u32 = 1;

const ALLOWED_HTTP_METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
const FORBIDDEN_OAUTH_PREFIXES: &[&str] = &[
    "~/.ssh",
    "~/.aws",
    "~/.gnupg",
    "~/.kube",
    "~/.netrc",
    "~/Library/Keychains",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u32,
    pub profile: ProfileConfig,
    pub egress: EgressConfig,
    #[serde(default)]
    pub secrets: Vec<SecretConfig>,
    pub taint: TaintConfig,
    pub sandbox: SandboxConfig,
    #[serde(default)]
    pub mcp_servers: Vec<McpServerConfig>,
    pub audit: AuditConfig,
    /// Settings of the secretless mode. Only a policy that uses it has this block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<VaultConfig>,
}

/// The `vault:` block: what `taintlock run --vault` captures and allows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultConfig {
    /// Same effect as `--vault` on the command line.
    #[serde(default)]
    pub enabled: bool,
    /// Variables of the calling shell to capture, as `--vault-env` does.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capture_env: Vec<String>,
    /// Dotenv files to capture from, as `--vault-env-file` does.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_files: Vec<String>,
    /// Whether the built-in provider bindings apply.
    #[serde(default = "default_true")]
    pub presets: bool,
    /// Scoped presets that are off by default, such as `github-api-write=OWNER/REPO`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preset_opt_in: Vec<String>,
    /// The Basic user name of the `github-git-basic` preset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_username: Option<String>,
    /// Names that may still be used for a model host after untrusted content was read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tier0_credentials: Vec<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileConfig {
    pub name: String,
    pub auth_mode: AuthMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthMode {
    ApiKey,
    OauthCompat,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressConfig {
    #[serde(default)]
    pub intercept_hosts: Vec<String>,
    #[serde(default)]
    pub tunnel_hosts: Vec<String>,
    #[serde(default)]
    pub llm_hosts: Vec<String>,
    /// Hosts a sandboxed shell may tunnel to. Read in compose mode only; none by default.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shell_hosts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretConfig {
    pub name: String,
    pub source: SecretSource,
    pub inject: Vec<SecretInjectionRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SecretSource {
    EnvFile {
        path: String,
        key: String,
    },
    Keychain {
        service: String,
        account: String,
    },
    /// A variable of the calling shell. Vault mode only.
    Env {
        var: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretInjectionRule {
    pub host: String,
    pub methods: Vec<String>,
    pub path_prefix: String,
    pub header: String,
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default, skip_serializing_if = "InjectScheme::is_default")]
    pub scheme: InjectScheme,
    /// The user name that `basic_password` accepts. Without it any user name is accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basic_username: Option<String>,
    /// The port the rule applies to. Without it a vault session means 443 and any other session
    /// means every port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

/// Where in the header the token stands.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InjectScheme {
    /// The whole value is `prefix` plus the token.
    #[default]
    Header,
    /// The token is the password of a `Basic` credential.
    BasicPassword,
}

impl InjectScheme {
    pub fn is_default(&self) -> bool {
        *self == Self::Header
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaintConfig {
    pub on_untrusted_read: UntrustedSinkPolicy,
    /// Reserved and not enforced. Entries are validated (no empty values, no wildcards) and
    /// accepted for forward compatibility, but they have no runtime effect: listing a path here
    /// does not deny reads of it and does not raise `SENSITIVE_READ`. The supervisor does not
    /// observe file reads made by the confined agent tree. To keep a file from the agent, list
    /// it under `sandbox.deny_read` (see `THREAT_MODEL.md` for the platform limits of that
    /// list). `SENSITIVE_READ` is currently raised only when a vaulted secret is injected for a
    /// non-LLM host, or when a client reports it over the supervisor IPC.
    #[serde(default)]
    pub sensitive_paths: Vec<String>,
    #[serde(default)]
    pub trusted_read_hosts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UntrustedSinkPolicy {
    pub external_write: TaintSinkAction,
    pub mcp_external_write: TaintSinkAction,
    pub mcp_exec: TaintSinkAction,
    pub shell_network_write: TaintSinkAction,
}

/// Only deny or prompt are legal for Tier 1 sinks after an untrusted read.
/// Attempting to configure "allow" fails closed during deserialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintSinkAction {
    Deny,
    Prompt,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxConfig {
    pub workspace: String,
    pub deny_read: Vec<String>,
    pub deny_write: Vec<String>,
    #[serde(default)]
    pub allow_oauth_paths: Vec<String>,
    /// How the agent is confined. Only the opt-in compose mode is ever written out.
    #[serde(default, skip_serializing_if = "SandboxMode::is_default")]
    pub mode: SandboxMode,
    /// More paths the namespace box shows read-only, such as toolchains. Read in compose mode only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compose_read_paths: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxMode {
    /// Seatbelt on macOS, Landlock on Linux.
    #[default]
    Default,
    /// An outer bubblewrap box with the vendor's own shell sandbox inside it. Linux only.
    ComposeBwrap,
}

impl SandboxMode {
    pub fn is_default(&self) -> bool {
        *self == Self::Default
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerConfig {
    pub name: String,
    pub command: Vec<String>,
    pub require_lock: bool,
    pub default_source: TaintSourceClass,
    pub default_sink: TaintSinkClass,
    #[serde(default)]
    pub tools: BTreeMap<String, McpToolPolicy>,
    /// Optional rules classifying individual resources by adapter-attested origin. Reads that a
    /// rule covers are `untrusted` unless their origin metadata matches a `trusted` rule.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_rules: Vec<McpResourceRule>,
}

/// Classifies MCP reads by origin URI instead of by tool or server.
///
/// The origin comes from protocol metadata written by the pinned server (`result._meta` for
/// `tools/call`, the requested and returned URIs for `resources/read`), never from content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpResourceRule {
    /// Stable name written to audit records.
    pub id: String,
    /// Absolute URI. With a trailing `/` it covers everything below it, otherwise it is exact.
    /// The longest matching origin wins.
    pub origin: String,
    pub source: TaintSourceClass,
    /// Tools whose `tools/call` responses must carry `_meta.taintlock_origin`.
    #[serde(default)]
    pub tools: Vec<String>,
    /// Whether the rule covers `resources/read`.
    #[serde(default)]
    pub resources_read: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintSourceClass {
    Trusted,
    Untrusted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintSinkClass {
    None,
    LocalRead,
    ExternalWrite,
    Exec,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpToolPolicy {
    pub source: TaintSourceClass,
    pub sink: TaintSinkClass,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    pub path: String,
    pub fail_closed: bool,
}

impl Config {
    /// Load and strictly validate a `taintlock.yaml` policy file from disk.
    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path).map_err(|err| TaintLockError::io(path, err))?;
        let cfg = Self::from_yaml_str(&raw)?;
        cfg.warn_reserved();
        Ok(cfg)
    }

    /// Say once which accepted settings have no effect.
    pub(crate) fn warn_reserved(&self) {
        if !self.taint.sensitive_paths.is_empty() {
            eprintln!(
                "taintlock warning: taint.sensitive_paths is reserved and not enforced; use sandbox.deny_read to block reads of a path"
            );
        }
    }

    /// Parse and strictly validate a `taintlock.yaml` document.
    pub fn from_yaml_str(raw: &str) -> Result<Self> {
        if raw.trim().is_empty() {
            return Err(TaintLockError::ConfigParse(
                "policy document is empty".to_string(),
            ));
        }

        let cfg: Self = serde_yaml::from_str(raw)
            .map_err(|err| TaintLockError::ConfigParse(err.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Perform fail-closed semantic validation over every policy section.
    pub fn validate(&self) -> Result<()> {
        if self.version != SUPPORTED_CONFIG_VERSION {
            return Err(TaintLockError::ConfigValidation(format!(
                "unsupported config version {}; expected {}",
                self.version, SUPPORTED_CONFIG_VERSION
            )));
        }

        validate_identifier(&self.profile.name, "profile.name")?;

        let intercept_set =
            validate_host_list(&self.egress.intercept_hosts, "egress.intercept_hosts")?;
        let tunnel_set = validate_host_list(&self.egress.tunnel_hosts, "egress.tunnel_hosts")?;
        let llm_set = validate_host_list(&self.egress.llm_hosts, "egress.llm_hosts")?;

        if intercept_set.is_empty() && tunnel_set.is_empty() {
            return Err(TaintLockError::ConfigValidation(
                "egress allowlist is empty: specify at least one host in egress.intercept_hosts or egress.tunnel_hosts".to_string(),
            ));
        }

        for host in &intercept_set {
            if tunnel_set.contains(host) {
                return Err(TaintLockError::ConfigValidation(format!(
                    "egress host '{}' cannot appear in both intercept_hosts and tunnel_hosts",
                    host
                )));
            }
        }

        for host in &llm_set {
            if !intercept_set.contains(host) {
                return Err(TaintLockError::ConfigValidation(format!(
                    "egress.llm_hosts entry '{}' must also be listed in egress.intercept_hosts so secret scrubbing is enforced",
                    host
                )));
            }
        }

        let shell_set = validate_host_list(&self.egress.shell_hosts, "egress.shell_hosts")?;
        if let Some(host) = shell_set.intersection(&llm_set).next() {
            return Err(TaintLockError::ConfigValidation(format!(
                "egress.shell_hosts entry '{host}' is also in egress.llm_hosts; the shell door never serves a model host"
            )));
        }

        validate_secrets(&self.secrets, &intercept_set)?;
        if let Some(vault) = &self.vault {
            validate_vault(vault, &self.secrets)?;
        }
        validate_taint(&self.taint)?;
        validate_sandbox(&self.sandbox, self.profile.auth_mode)?;
        validate_mcp_servers(&self.mcp_servers)?;
        validate_audit(&self.audit)?;

        Ok(())
    }

    /// SHA-256 of the canonical JSON of the settings that decide source classes and sink
    /// verdicts. Secrets, commands and paths are left out, so this identifies the decision
    /// policy, not the policy file.
    pub fn decision_policy_sha256(&self) -> Result<String> {
        let sorted = |hosts: &[String]| hosts.iter().cloned().collect::<BTreeSet<_>>();
        let servers: BTreeMap<&str, serde_json::Value> = self
            .mcp_servers
            .iter()
            .map(|s| {
                (
                    s.name.as_str(),
                    serde_json::json!({
                        "default_source": s.default_source,
                        "default_sink": s.default_sink,
                        "tools": s.tools,
                        "resource_rules": s.resource_rules,
                    }),
                )
            })
            .collect();
        let body = serde_json::json!({
            "on_untrusted_read": self.taint.on_untrusted_read,
            "llm_hosts": sorted(&self.egress.llm_hosts),
            "trusted_read_hosts": sorted(&self.taint.trusted_read_hosts),
            "mcp_servers": servers,
        });
        Ok(sha256_hex(canonical_json_string(&body)?.as_bytes()))
    }

    /// Generate a strict starter configuration that passes all fail-closed checks.
    pub fn starter_yaml(auth_mode: AuthMode) -> String {
        match auth_mode {
            AuthMode::ApiKey => STARTER_API_KEY_YAML.to_string(),
            AuthMode::OauthCompat => STARTER_OAUTH_COMPAT_YAML.to_string(),
        }
    }

    /// Generate a strict starter configuration for Codex CLI (`api.openai.com`).
    pub fn starter_codex_yaml() -> String {
        STARTER_CODEX_CLI_YAML.to_string()
    }
}

fn validate_secrets(secrets: &[SecretConfig], intercept_hosts: &BTreeSet<String>) -> Result<()> {
    let mut seen_names = BTreeSet::new();
    for secret in secrets {
        validate_env_name(&secret.name)?;
        if !seen_names.insert(secret.name.as_str()) {
            return Err(TaintLockError::ConfigValidation(format!(
                "duplicate secret name '{}'",
                secret.name
            )));
        }

        match &secret.source {
            SecretSource::EnvFile { path, key } => {
                validate_non_empty_clean(path, "secrets[].source.path")?;
                validate_env_name(key)?;
            }
            SecretSource::Keychain { service, account } => {
                validate_non_empty_clean(service, "secrets[].source.service")?;
                validate_non_empty_clean(account, "secrets[].source.account")?;
            }
            SecretSource::Env { var } => crate::vault_env::check_capture_name(var)?,
        }

        if secret.inject.is_empty() {
            return Err(TaintLockError::ConfigValidation(format!(
                "secret '{}' must declare at least one inject binding",
                secret.name
            )));
        }

        for rule in &secret.inject {
            validate_exact_host(&rule.host, "secrets[].inject[].host")?;
            if !intercept_hosts.contains(&rule.host) {
                return Err(TaintLockError::ConfigValidation(format!(
                    "secret '{}' injection host '{}' must be listed in egress.intercept_hosts",
                    secret.name, rule.host
                )));
            }

            if rule.methods.is_empty() {
                return Err(TaintLockError::ConfigValidation(format!(
                    "secret '{}' injection rule for '{}' must list at least one HTTP method",
                    secret.name, rule.host
                )));
            }

            let mut seen_methods = BTreeSet::new();
            for method in &rule.methods {
                if !ALLOWED_HTTP_METHODS.contains(&method.as_str()) {
                    return Err(TaintLockError::ConfigValidation(format!(
                        "secret '{}' injection rule has invalid HTTP method '{}' (wildcards and non-standard verbs are forbidden)",
                        secret.name, method
                    )));
                }
                if !seen_methods.insert(method.as_str()) {
                    return Err(TaintLockError::ConfigValidation(format!(
                        "secret '{}' injection rule repeats HTTP method '{}'",
                        secret.name, method
                    )));
                }
            }

            validate_path_prefix(&rule.path_prefix, &secret.name)?;
            validate_header_name(&rule.header, &secret.name)?;

            if let Some(prefix) = &rule.prefix {
                if prefix.bytes().any(|b| b < 0x20 || b == 0x7f) {
                    return Err(TaintLockError::ConfigValidation(format!(
                        "secret '{}' injection prefix contains control characters",
                        secret.name
                    )));
                }
            }
            validate_scheme(rule, &secret.name)?;
        }
    }
    Ok(())
}

fn validate_scheme(rule: &SecretInjectionRule, secret_name: &str) -> Result<()> {
    let fail = |what: &str| {
        Err(TaintLockError::ConfigValidation(format!(
            "secret '{secret_name}' injection rule for '{}' {what}",
            rule.host
        )))
    };
    if rule.port == Some(0) {
        return fail("has port 0; use 1 to 65535");
    }
    match rule.scheme {
        InjectScheme::Header if rule.basic_username.is_some() => {
            fail("sets basic_username without scheme: basic_password")
        }
        InjectScheme::Header => Ok(()),
        InjectScheme::BasicPassword if !rule.header.eq_ignore_ascii_case("authorization") => {
            fail("uses basic_password, which needs header: Authorization")
        }
        InjectScheme::BasicPassword if rule.prefix.is_some() => {
            fail("uses basic_password, which takes no prefix")
        }
        InjectScheme::BasicPassword => match &rule.basic_username {
            Some(user) => validate_basic_username(user),
            None => Ok(()),
        },
    }
}

/// 1 to 128 visible ASCII bytes without `:`, which ends the user name in a Basic credential.
pub(crate) fn validate_basic_username(user: &str) -> Result<()> {
    let visible = |b: u8| (0x21..=0x7e).contains(&b) && b != b':';
    if user.is_empty() || user.len() > 128 || !user.bytes().all(visible) {
        return Err(TaintLockError::ConfigValidation(
            "a Basic user name must be 1 to 128 visible ASCII characters without ':'".to_string(),
        ));
    }
    Ok(())
}

fn validate_vault(vault: &VaultConfig, secrets: &[SecretConfig]) -> Result<()> {
    for (field, names) in [
        ("vault.capture_env", &vault.capture_env),
        ("vault.tier0_credentials", &vault.tier0_credentials),
    ] {
        let mut seen = BTreeSet::new();
        for name in names {
            crate::vault_env::check_capture_name(name)?;
            if !seen.insert(name) {
                return Err(TaintLockError::ConfigValidation(format!(
                    "{field} repeats '{name}'"
                )));
            }
        }
    }
    for path in &vault.env_files {
        validate_non_empty_clean(path, "vault.env_files")?;
    }
    for opt_in in &vault.preset_opt_in {
        crate::vault_env::PresetOptIn::parse(opt_in)?;
    }
    if let Some(user) = &vault.git_username {
        validate_basic_username(user)?;
    }
    if vault.enabled {
        secrets
            .iter()
            .try_for_each(crate::vault_env::check_binding_hosts)?;
    }
    Ok(())
}

fn validate_taint(taint: &TaintConfig) -> Result<()> {
    let _ = validate_host_list(&taint.trusted_read_hosts, "taint.trusted_read_hosts")?;

    for path in &taint.sensitive_paths {
        validate_non_empty_clean(path, "taint.sensitive_paths")?;
        if path.trim() == "*" || path.contains('*') {
            return Err(TaintLockError::ConfigValidation(format!(
                "taint.sensitive_paths entry '{}' must not use wildcards",
                path
            )));
        }
    }
    Ok(())
}

fn validate_sandbox(sandbox: &SandboxConfig, auth_mode: AuthMode) -> Result<()> {
    validate_non_empty_clean(&sandbox.workspace, "sandbox.workspace")?;
    let ws = sandbox.workspace.trim();
    if ws == "/" || ws == "~" || ws == "~/" || ws == "$HOME" {
        return Err(TaintLockError::ConfigValidation(format!(
            "sandbox.workspace '{}' is too broad; specify a project directory",
            sandbox.workspace
        )));
    }

    if sandbox.deny_read.is_empty() {
        return Err(TaintLockError::ConfigValidation(
            "sandbox.deny_read must not be empty".to_string(),
        ));
    }
    for entry in &sandbox.deny_read {
        validate_non_empty_clean(entry, "sandbox.deny_read")?;
    }

    if sandbox.deny_write.is_empty() {
        return Err(TaintLockError::ConfigValidation(
            "sandbox.deny_write must not be empty".to_string(),
        ));
    }
    for entry in &sandbox.deny_write {
        validate_non_empty_clean(entry, "sandbox.deny_write")?;
    }

    for entry in &sandbox.compose_read_paths {
        validate_narrow_path(entry, "sandbox.compose_read_paths")?;
        let trimmed = entry.trim();
        for sensitive in COMPOSE_SENSITIVE_HOME {
            let below = trimmed
                .strip_prefix("~/")
                .is_some_and(|path| Path::new(path).starts_with(sensitive));
            if below {
                return Err(TaintLockError::ConfigValidation(format!(
                    "sandbox.compose_read_paths cannot grant access to sensitive path '{entry}'"
                )));
            }
        }
    }

    match auth_mode {
        AuthMode::ApiKey => {
            if !sandbox.allow_oauth_paths.is_empty() {
                return Err(TaintLockError::ConfigValidation(
                    "sandbox.allow_oauth_paths is forbidden when profile.auth_mode is api-key"
                        .to_string(),
                ));
            }
        }
        AuthMode::OauthCompat => {
            for entry in &sandbox.allow_oauth_paths {
                validate_narrow_path(entry, "sandbox.allow_oauth_paths")?;
                let trimmed = entry.trim();
                for forbidden in FORBIDDEN_OAUTH_PREFIXES {
                    if trimmed == *forbidden || trimmed.starts_with(&format!("{}/", forbidden)) {
                        return Err(TaintLockError::ConfigValidation(format!(
                            "sandbox.allow_oauth_paths cannot grant access to sensitive path '{}'",
                            entry
                        )));
                    }
                }
            }
        }
    }

    Ok(())
}

/// Refuse an entry that grants a whole disk or home, or that needs interpretation.
fn validate_narrow_path(entry: &str, field: &str) -> Result<()> {
    validate_non_empty_clean(entry, field)?;
    let trimmed = entry.trim();
    if ["/", "~", "~/"].contains(&trimmed) || trimmed.contains("..") || trimmed.contains('*') {
        return Err(TaintLockError::ConfigValidation(format!(
            "{field} entry '{entry}' is too broad or uses path traversal"
        )));
    }
    Ok(())
}

fn validate_mcp_servers(servers: &[McpServerConfig]) -> Result<()> {
    let mut seen_names = BTreeSet::new();
    for server in servers {
        validate_identifier(&server.name, "mcp_servers[].name")?;
        if !seen_names.insert(server.name.as_str()) {
            return Err(TaintLockError::ConfigValidation(format!(
                "duplicate MCP server name '{}'",
                server.name
            )));
        }

        if server.command.is_empty() {
            return Err(TaintLockError::ConfigValidation(format!(
                "mcp_servers '{}' must declare a non-empty command array",
                server.name
            )));
        }
        validate_non_empty_clean(&server.command[0], "mcp_servers[].command[0]")?;
        for arg in &server.command[1..] {
            if arg.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
                return Err(TaintLockError::ConfigValidation(format!(
                    "mcp_servers '{}' command argument contains control characters",
                    server.name
                )));
            }
        }

        if !server.require_lock {
            return Err(TaintLockError::ConfigValidation(format!(
                "mcp_servers '{}' sets require_lock=false; schema lock pinning cannot be disabled",
                server.name
            )));
        }

        for tool_name in server.tools.keys() {
            validate_tool_name(tool_name, &server.name)?;
        }
        validate_resource_rules(server)?;
    }
    Ok(())
}

fn validate_resource_rules(server: &McpServerConfig) -> Result<()> {
    let mut ids = BTreeSet::new();
    let mut origins = BTreeSet::new();
    for rule in &server.resource_rules {
        let fail = |what: String| {
            Err(TaintLockError::ConfigValidation(format!(
                "mcp_servers '{}' resource rule '{}' {}",
                server.name, rule.id, what
            )))
        };
        validate_identifier(&rule.id, "mcp_servers[].resource_rules[].id")?;
        if !ids.insert(rule.id.as_str()) {
            return fail("repeats an id".to_string());
        }
        if !is_canonical_origin(&rule.origin) {
            return fail(format!(
                "origin '{}' must be an absolute URI (scheme://authority/path) without wildcards, credentials, query, fragment, encoded separators or dot segments",
                rule.origin
            ));
        }
        if !origins.insert(rule.origin.as_str()) {
            return fail("repeats an origin".to_string());
        }
        if rule.tools.is_empty() && !rule.resources_read {
            return fail("must list tools or set resources_read: true".to_string());
        }
        let mut tools = BTreeSet::new();
        for tool in &rule.tools {
            validate_tool_name(tool, &server.name)?;
            if !tools.insert(tool.as_str()) {
                return fail(format!("repeats tool '{}'", tool));
            }
        }
    }
    Ok(())
}

fn validate_audit(audit: &AuditConfig) -> Result<()> {
    validate_non_empty_clean(&audit.path, "audit.path")?;
    if !audit.fail_closed {
        return Err(TaintLockError::ConfigValidation(
            "audit.fail_closed must be true; disabling fail-closed auditing is forbidden"
                .to_string(),
        ));
    }
    Ok(())
}

fn validate_host_list(hosts: &[String], field: &str) -> Result<BTreeSet<String>> {
    let mut seen = BTreeSet::new();
    for host in hosts {
        validate_exact_host(host, field)?;
        if !seen.insert(host.clone()) {
            return Err(TaintLockError::ConfigValidation(format!(
                "{} contains duplicate host '{}'",
                field, host
            )));
        }
    }
    Ok(seen)
}

/// Validate that a host entry is an exact lowercase DNS hostname or exact non-wildcard IPv4 address.
/// Rejects wildcards (`*`, `?`), CIDRs (`/`), schemes (`https://`), ports (`:443`), paths,
/// whitespace, uppercase letters, and unspecified addresses (`0.0.0.0`, `::`).
pub fn validate_exact_host(host: &str, field: &str) -> Result<()> {
    if host.is_empty() || host.len() > 253 {
        return Err(TaintLockError::ConfigValidation(format!(
            "{} contains invalid host '{}': must be 1 to 253 bytes",
            field, host
        )));
    }

    if host.contains('*')
        || host.contains('?')
        || host.contains('/')
        || host.contains(':')
        || host.contains('@')
        || host.contains('#')
        || host.contains('[')
        || host.contains(']')
        || host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || !(0x21..=0x7e).contains(&b))
    {
        return Err(TaintLockError::ConfigValidation(format!(
            "{} contains forbidden wildcard, scheme, port, CIDR, or non-ASCII character in host '{}'",
            field, host
        )));
    }

    if let Ok(ipv4) = host.parse::<Ipv4Addr>() {
        if ipv4.is_unspecified() || ipv4.is_broadcast() {
            return Err(TaintLockError::ConfigValidation(format!(
                "{} forbids unspecified or broadcast IPv4 address '{}'",
                field, host
            )));
        }
        return Ok(());
    }

    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(TaintLockError::ConfigValidation(format!(
            "{} contains malformed hostname '{}'",
            field, host
        )));
    }

    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(TaintLockError::ConfigValidation(format!(
                "{} contains invalid DNS label in '{}'",
                field, host
            )));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(TaintLockError::ConfigValidation(format!(
                "{} contains label starting or ending with hyphen in '{}'",
                field, host
            )));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(TaintLockError::ConfigValidation(format!(
                "{} requires lowercase ASCII DNS hostnames (got '{}')",
                field, host
            )));
        }
    }

    Ok(())
}

fn validate_identifier(value: &str, field: &str) -> Result<()> {
    if value.is_empty() || value.len() > 64 {
        return Err(TaintLockError::ConfigValidation(format!(
            "{} must be 1 to 64 characters (got '{}')",
            field, value
        )));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(TaintLockError::ConfigValidation(format!(
            "{} contains invalid characters in '{}'",
            field, value
        )));
    }
    Ok(())
}

fn validate_env_name(value: &str) -> Result<()> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(TaintLockError::ConfigValidation(format!(
            "secret identifier '{}' must be 1 to 64 characters",
            value
        )));
    }
    if !bytes[0].is_ascii_uppercase() {
        return Err(TaintLockError::ConfigValidation(format!(
            "secret identifier '{}' must start with an uppercase ASCII letter",
            value
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
    {
        return Err(TaintLockError::ConfigValidation(format!(
            "secret identifier '{}' must contain only A-Z, 0-9, and underscore",
            value
        )));
    }
    Ok(())
}

fn validate_path_prefix(path_prefix: &str, secret_name: &str) -> Result<()> {
    if !path_prefix.starts_with('/') {
        return Err(TaintLockError::ConfigValidation(format!(
            "secret '{}' path_prefix '{}' must start with '/'",
            secret_name, path_prefix
        )));
    }
    if path_prefix.contains('*')
        || path_prefix.contains('?')
        || path_prefix.contains('#')
        || path_prefix
            .bytes()
            .any(|b| b.is_ascii_whitespace() || !(0x21..=0x7e).contains(&b))
    {
        return Err(TaintLockError::ConfigValidation(format!(
            "secret '{}' path_prefix '{}' contains forbidden wildcard, query, or whitespace",
            secret_name, path_prefix
        )));
    }
    if path_prefix.split('/').any(|seg| seg == "..") {
        return Err(TaintLockError::ConfigValidation(format!(
            "secret '{}' path_prefix '{}' must not contain '..' traversal segments",
            secret_name, path_prefix
        )));
    }
    Ok(())
}

fn validate_header_name(header: &str, secret_name: &str) -> Result<()> {
    if header.is_empty() || header.len() > 128 {
        return Err(TaintLockError::ConfigValidation(format!(
            "secret '{}' header '{}' must be 1 to 128 bytes",
            secret_name, header
        )));
    }
    if !header
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(TaintLockError::ConfigValidation(format!(
            "secret '{}' header '{}' contains invalid HTTP header characters",
            secret_name, header
        )));
    }
    Ok(())
}

fn validate_tool_name(tool: &str, server_name: &str) -> Result<()> {
    if tool.is_empty() || tool.len() > 128 {
        return Err(TaintLockError::ConfigValidation(format!(
            "mcp_servers '{}' tool name '{}' must be 1 to 128 characters",
            server_name, tool
        )));
    }
    if tool.contains('*')
        || tool
            .bytes()
            .any(|b| b.is_ascii_whitespace() || !(0x21..=0x7e).contains(&b))
    {
        return Err(TaintLockError::ConfigValidation(format!(
            "mcp_servers '{}' tool name '{}' contains invalid or wildcard characters",
            server_name, tool
        )));
    }
    Ok(())
}

fn validate_non_empty_clean(value: &str, field: &str) -> Result<()> {
    if value.trim().is_empty() {
        return Err(TaintLockError::ConfigValidation(format!(
            "{} must not be empty",
            field
        )));
    }
    if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(TaintLockError::ConfigValidation(format!(
            "{} contains control characters",
            field
        )));
    }
    Ok(())
}

const STARTER_API_KEY_YAML: &str = r#"version: 1

profile:
  name: claude-code-apikey
  auth_mode: api-key

egress:
  intercept_hosts:
    - api.anthropic.com
  tunnel_hosts:
    - crates.io
    - registry.npmjs.org
  llm_hosts:
    - api.anthropic.com

secrets:
  - name: ANTHROPIC_API_KEY
    source:
      type: keychain
      service: taintlock-anthropic
      account: default
    inject:
      - host: api.anthropic.com
        methods:
          - POST
        path_prefix: /v1/
        header: x-api-key

taint:
  on_untrusted_read:
    external_write: prompt
    mcp_external_write: deny
    mcp_exec: deny
    shell_network_write: prompt
  trusted_read_hosts:
    - api.anthropic.com

sandbox:
  workspace: "."
  deny_read:
    - ~/.ssh
    - ~/.aws
    - ~/.gnupg
    - ~/.kube
    - ~/.netrc
    - .env
  deny_write:
    - .git/hooks
    - ~/.zshrc
    - ~/.bashrc
    - ~/Library/LaunchAgents
  allow_oauth_paths: []

mcp_servers: []

audit:
  path: .taintlock/audit.jsonl
  fail_closed: true
"#;

const STARTER_OAUTH_COMPAT_YAML: &str = r#"version: 1

profile:
  name: claude-code-oauth
  auth_mode: oauth-compat

egress:
  intercept_hosts:
    - api.anthropic.com
  tunnel_hosts:
    - crates.io
    - registry.npmjs.org
  llm_hosts:
    - api.anthropic.com

secrets: []

taint:
  on_untrusted_read:
    external_write: prompt
    mcp_external_write: deny
    mcp_exec: deny
    shell_network_write: prompt
  trusted_read_hosts:
    - api.anthropic.com

sandbox:
  workspace: "."
  deny_read:
    - ~/.ssh
    - ~/.aws
    - ~/.gnupg
    - ~/.kube
    - ~/.netrc
    - .env
  deny_write:
    - .git/hooks
    - ~/.zshrc
    - ~/.bashrc
    - ~/Library/LaunchAgents
  allow_oauth_paths:
    - ~/.claude

mcp_servers: []

audit:
  path: .taintlock/audit.jsonl
  fail_closed: true
"#;

const STARTER_CODEX_CLI_YAML: &str = r#"version: 1

profile:
  name: codex-cli
  auth_mode: api-key

egress:
  intercept_hosts:
    - api.openai.com
  tunnel_hosts:
    - crates.io
    - registry.npmjs.org
  llm_hosts:
    - api.openai.com

secrets:
  - name: OPENAI_API_KEY
    source:
      type: keychain
      service: taintlock-openai
      account: default
    inject:
      - host: api.openai.com
        methods:
          - POST
        path_prefix: /v1/
        header: Authorization
        prefix: "Bearer "

taint:
  on_untrusted_read:
    external_write: prompt
    mcp_external_write: deny
    mcp_exec: deny
    shell_network_write: prompt
  trusted_read_hosts:
    - api.openai.com

sandbox:
  workspace: "."
  deny_read:
    - ~/.ssh
    - ~/.aws
    - ~/.gnupg
    - ~/.kube
    - ~/.netrc
    - .env
  deny_write:
    - .git/hooks
    - ~/.zshrc
    - ~/.bashrc
    - ~/Library/LaunchAgents
  allow_oauth_paths: []

mcp_servers: []

audit:
  path: .taintlock/audit.jsonl
  fail_closed: true
"#;

#[cfg(test)]
pub(crate) mod vault_tests {
    use super::*;

    /// A policy without secrets, to which a test adds its own.
    pub(crate) const BASE: &str = r#"
version: 1
profile: {name: fixture, auth_mode: api-key}
egress:
  intercept_hosts: [api.github.com, github.com, api.anthropic.com, 127.0.0.1]
  llm_hosts: [api.anthropic.com]
taint:
  on_untrusted_read:
    external_write: deny
    mcp_external_write: deny
    mcp_exec: deny
    shell_network_write: deny
sandbox: {workspace: ./fixture, deny_read: [./private], deny_write: [./private]}
audit: {path: ./unused, fail_closed: true}
"#;

    fn parse(extra: &str) -> Result<Config> {
        Config::from_yaml_str(&format!("{BASE}{extra}"))
    }

    fn secret(inject: &str) -> String {
        format!(
            "secrets:\n  - name: KEY\n    source: {{type: env, var: KEY}}\n    inject:\n      - \
             {{host: api.github.com, methods: [GET], path_prefix: /, {inject}}}\n"
        )
    }

    #[test]
    fn u9_the_new_keys_parse_and_keep_their_defaults() {
        let plain = parse("").unwrap();
        assert!(plain.vault.is_none());
        assert!(!serde_yaml::to_string(&plain).unwrap().contains("vault"));

        let cfg = parse("vault: {}").unwrap();
        let vault = cfg.vault.clone().unwrap();
        assert!(!vault.enabled && vault.presets && vault.capture_env.is_empty());
        let full = "vault:\n  enabled: true\n  capture_env: [KEY]\n  env_files: [~/keys.env]\n  \
                    presets: false\n  preset_opt_in: [github-api-write=o/r, github-git-basic=o/r]\n  \
                    git_username: me\n  tier0_credentials: [KEY]\n";
        let cfg = parse(full).unwrap();
        let yaml = serde_yaml::to_string(&cfg).unwrap();
        assert_eq!(Config::from_yaml_str(&yaml).unwrap(), cfg);

        let cfg = parse(&secret(
            "header: Authorization, scheme: basic_password, \
                                 basic_username: me, port: 8443",
        ))
        .unwrap();
        let rule = &cfg.secrets[0].inject[0];
        assert_eq!(rule.scheme, InjectScheme::BasicPassword);
        assert_eq!(rule.port, Some(8443));
        assert_eq!(
            cfg.secrets[0].source,
            SecretSource::Env {
                var: "KEY".to_string()
            }
        );

        // A rule without the new keys is written as it was.
        let cfg = parse(&secret("header: Authorization, prefix: 'Bearer '")).unwrap();
        let yaml = serde_yaml::to_string(&cfg).unwrap();
        for key in ["scheme", "basic_username", "port"] {
            assert!(!yaml.contains(key), "{key} is in {yaml}");
        }
    }

    #[test]
    fn u9_combinations_that_mean_nothing_are_rejected() {
        for extra in [
            "vault: {capture_env: [PATH]}",
            "vault: {capture_env: [A-B]}",
            "vault: {capture_env: [KEY, KEY]}",
            "vault: {tier0_credentials: ['']}",
            "vault: {env_files: ['']}",
            "vault: {preset_opt_in: [github-api-write]}",
            "vault: {preset_opt_in: ['github-git-basic=*']}",
            "vault: {preset_opt_in: ['github-api-write=o/../r']}",
            "vault: {git_username: 'a:b'}",
            "vault: {git_username: ''}",
            "vault: {unknown: true}",
        ] {
            assert!(parse(extra).is_err(), "{extra}");
        }
        for inject in [
            "header: Authorization, scheme: basic_password, prefix: x",
            "header: Authorization, basic_username: me",
            "header: Authorization, scheme: basic_password, basic_username: 'a:b'",
            "header: X-Key, scheme: basic_password",
            "header: Authorization, port: 0",
            "header: Authorization, port: 65536",
        ] {
            assert!(parse(&secret(inject)).is_err(), "{inject}");
        }
    }

    #[test]
    fn u9_h11_an_address_is_no_host_for_a_vault() {
        let text =
            "secrets:\n  - name: KEY\n    source: {type: env, var: KEY}\n    inject:\n      - \
                    {host: 127.0.0.1, methods: [GET], path_prefix: /, header: X-Key}\n";
        let parse = |extra: &str| parse(&format!("{text}{extra}"));
        parse("").unwrap();
        let error = parse("vault: {enabled: true}\n").unwrap_err().to_string();
        assert!(error.contains("IP address 127.0.0.1"), "{error}");
    }
}
