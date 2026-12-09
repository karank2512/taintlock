use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::config::{Config, SecretConfig, SecretInjectionRule, SecretSource};
use crate::error::{Result, TaintLockError};
use crate::scrubber::ScrubRuleSet;

/// Prefix for every session-bound opaque secret handle exposed to confined agents.
pub const HANDLE_PREFIX: &str = "tl_sec_";
/// Total ASCII length of `tl_sec_` plus 32 lowercase hex characters.
pub const HANDLE_LEN: usize = HANDLE_PREFIX.len() + 32;

/// Abstraction over host secret sources so real Keychain and `.env` loading can be
/// tested cleanly with deterministic fixtures without reading host credentials.
pub trait SecretBackend: Send + Sync {
    fn read_env_file(&self, path: &Path, key: &str) -> Result<Zeroizing<String>>;
    fn read_keychain(&self, service: &str, account: &str) -> Result<Zeroizing<String>>;
}

/// Real host secret backend reading `.env` files outside the sandbox and querying
/// the OS keyring via `/usr/bin/security` (macOS) or `secret-tool` (Linux).
#[derive(Debug, Clone)]
pub struct HostSecretBackend {
    base_dir: PathBuf,
    keychain_bin: PathBuf,
}

impl Default for HostSecretBackend {
    fn default() -> Self {
        Self::new(".")
    }
}

impl HostSecretBackend {
    pub fn new(base_dir: impl Into<PathBuf>) -> Self {
        #[cfg(target_os = "macos")]
        let keychain_bin = PathBuf::from("/usr/bin/security");
        #[cfg(not(target_os = "macos"))]
        let keychain_bin = PathBuf::from("secret-tool");

        Self {
            base_dir: base_dir.into(),
            keychain_bin,
        }
    }

    /// Override the executable path used for keychain lookups (useful for fixture tests).
    pub fn with_keychain_bin(mut self, bin: impl Into<PathBuf>) -> Self {
        self.keychain_bin = bin.into();
        self
    }

    fn resolve_path(&self, path: &Path) -> PathBuf {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.base_dir.join(path)
        }
    }
}

impl SecretBackend for HostSecretBackend {
    fn read_env_file(&self, path: &Path, key: &str) -> Result<Zeroizing<String>> {
        let resolved = self.resolve_path(path);
        let raw = Zeroizing::new(
            fs::read_to_string(&resolved).map_err(|err| TaintLockError::io(&resolved, err))?,
        );
        parse_env_file_content(&raw, key)
    }

    fn read_keychain(&self, service: &str, account: &str) -> Result<Zeroizing<String>> {
        let mut cmd = Command::new(&self.keychain_bin);
        #[cfg(target_os = "macos")]
        {
            cmd.args(["find-generic-password", "-s", service, "-a", account, "-w"]);
        }
        #[cfg(not(target_os = "macos"))]
        {
            cmd.args(["lookup", "service", service, "account", account]);
        }

        let output = cmd.output().map_err(|err| {
            TaintLockError::Vault(format!(
                "failed to invoke keychain helper '{}': {}",
                self.keychain_bin.display(),
                err
            ))
        })?;

        if !output.status.success() {
            return Err(TaintLockError::Vault(format!(
                "keychain lookup failed for service '{}' account '{}' (exit code {:?})",
                service,
                account,
                output.status.code()
            )));
        }

        let mut stdout = Zeroizing::new(
            String::from_utf8(output.stdout)
                .map_err(|_| TaintLockError::Vault("keychain output is not valid UTF-8".into()))?,
        );
        let trimmed = stdout.trim_end_matches(['\r', '\n']).to_string();
        stdout.clear();
        let secret = Zeroizing::new(trimmed);
        if secret.is_empty() {
            return Err(TaintLockError::Vault(format!(
                "keychain returned empty secret for service '{}' account '{}'",
                service, account
            )));
        }
        Ok(secret)
    }
}

/// Parse a `.env` file body and extract `key` into a zeroizing string.
/// Supports `#` comments, optional `export ` prefixes, and matching single or double quotes.
pub fn parse_env_file_content(content: &str, key: &str) -> Result<Zeroizing<String>> {
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        if lhs.trim() != key {
            continue;
        }
        let val = unquote_env_value(rhs.trim());
        if val.is_empty() {
            return Err(TaintLockError::Vault(format!(
                "secret '{}' in env file is empty",
                key
            )));
        }
        return Ok(Zeroizing::new(val));
    }
    Err(TaintLockError::Vault(format!(
        "secret key '{}' not found in env file",
        key
    )))
}

fn unquote_env_value(raw: &str) -> String {
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        let inner = &raw[1..raw.len() - 1];
        inner
            .replace("\\n", "\n")
            .replace("\\r", "\r")
            .replace("\\t", "\t")
            .replace("\\\"", "\"")
            .replace("\\\\", "\\")
    } else if raw.len() >= 2 && raw.starts_with('\'') && raw.ends_with('\'') {
        raw[1..raw.len() - 1].to_string()
    } else {
        raw.to_string()
    }
}

struct VaultEntry {
    name: String,
    handle: String,
    value: Zeroizing<String>,
    inject: Vec<SecretInjectionRule>,
}

impl fmt::Debug for VaultEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultEntry")
            .field("name", &self.name)
            .field("handle", &self.handle)
            .field("value", &"<redacted>")
            .field("rule_count", &self.inject.len())
            .finish()
    }
}

/// Authorized outbound HTTP request headers after handle-to-secret substitution.
/// Real secret bytes live inside `Zeroizing<String>` header values and are wiped on drop.
pub struct AuthorizedRequest {
    pub headers: Vec<(String, Zeroizing<String>)>,
    pub injected_secrets: Vec<String>,
}

impl fmt::Debug for AuthorizedRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizedRequest")
            .field("header_count", &self.headers.len())
            .field("injected_secrets", &self.injected_secrets)
            .finish()
    }
}

/// Reason a request was denied by the secret vault (never contains secret bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestDenied {
    pub reason: String,
    pub secret_name: Option<String>,
}

/// In-memory session secret vault owned exclusively by the unsandboxed supervisor.
pub struct SecretVault {
    entries: Vec<VaultEntry>,
    by_handle: BTreeMap<String, usize>,
    by_name: BTreeMap<String, usize>,
    scrub_rules: Arc<ScrubRuleSet>,
}

impl fmt::Debug for SecretVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretVault")
            .field("secret_count", &self.entries.len())
            .field("entries", &self.entries)
            .finish()
    }
}

impl SecretVault {
    pub fn empty() -> Self {
        Self {
            entries: Vec::new(),
            by_handle: BTreeMap::new(),
            by_name: BTreeMap::new(),
            scrub_rules: Arc::new(ScrubRuleSet::empty()),
        }
    }

    /// Load all secrets declared in `cfg.secrets` through `backend`, minting fresh
    /// session-bound opaque handles (`tl_sec_<32hex>`) and precomputing scrub patterns.
    pub fn load_from_config(cfg: &Config, backend: &dyn SecretBackend) -> Result<Self> {
        let mut entries = Vec::with_capacity(cfg.secrets.len());
        let mut by_handle = BTreeMap::new();
        let mut by_name = BTreeMap::new();

        for secret_cfg in &cfg.secrets {
            let value = load_single_secret(secret_cfg, backend)?;
            if value.len() < 4 {
                return Err(TaintLockError::Vault(format!(
                    "secret '{}' is shorter than 4 bytes; refusing weak secret",
                    secret_cfg.name
                )));
            }
            let handle = mint_opaque_handle()?;
            let idx = entries.len();
            by_handle.insert(handle.clone(), idx);
            by_name.insert(secret_cfg.name.clone(), idx);
            entries.push(VaultEntry {
                name: secret_cfg.name.clone(),
                handle,
                value,
                inject: secret_cfg.inject.clone(),
            });
        }

        let scrub_rules = Arc::new(ScrubRuleSet::from_secrets(
            entries.iter().map(|e| (e.name.as_str(), e.value.as_str())),
        ));

        Ok(Self {
            entries,
            by_handle,
            by_name,
            scrub_rules,
        })
    }

    /// Return `(ENV_VAR_NAME, opaque_handle)` pairs safe to expose in child process env.
    pub fn child_env_handles(&self) -> Vec<(String, String)> {
        self.entries
            .iter()
            .map(|e| (e.name.clone(), e.handle.clone()))
            .collect()
    }

    pub fn handle_for(&self, secret_name: &str) -> Option<&str> {
        self.by_name
            .get(secret_name)
            .map(|&idx| self.entries[idx].handle.as_str())
    }

    pub fn scrub_rules(&self) -> Arc<ScrubRuleSet> {
        Arc::clone(&self.scrub_rules)
    }

    pub fn secret_count(&self) -> usize {
        self.entries.len()
    }

    /// Inspect an outbound HTTP request on an intercepted HTTPS host.
    ///
    /// * Rejects any minted handle or raw secret appearing in the request path/query or body.
    /// * Rejects any raw secret appearing in request headers.
    /// * Substitutes a minted handle in a header ONLY when `(host, method, path_prefix, header, prefix)`
    ///   strictly matches one of that secret's configured injection rules.
    /// * Fails closed on any disallowed host, method, path, header, or unknown handle misuse.
    pub fn authorize_and_rewrite_request(
        &self,
        host: &str,
        method: &str,
        target_path: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> std::result::Result<AuthorizedRequest, RequestDenied> {
        let path_only = target_path.split('?').next().unwrap_or(target_path);

        // 1. Never allow minted handles or raw secret bytes inside URL paths/queries or bodies.
        for entry in &self.entries {
            if target_path.contains(entry.handle.as_str()) {
                return Err(RequestDenied {
                    reason: format!(
                        "secret handle for '{}' is forbidden in request target path or query",
                        entry.name
                    ),
                    secret_name: Some(entry.name.clone()),
                });
            }
            if target_path.contains(entry.value.as_str()) {
                return Err(RequestDenied {
                    reason: format!(
                        "raw secret material for '{}' is forbidden in request target path or query",
                        entry.name
                    ),
                    secret_name: Some(entry.name.clone()),
                });
            }
            if contains_subslice(body, entry.handle.as_bytes()) {
                return Err(RequestDenied {
                    reason: format!(
                        "secret handle for '{}' is forbidden in request body",
                        entry.name
                    ),
                    secret_name: Some(entry.name.clone()),
                });
            }
            if contains_subslice(body, entry.value.as_bytes()) {
                return Err(RequestDenied {
                    reason: format!(
                        "raw secret material for '{}' is forbidden in request body",
                        entry.name
                    ),
                    secret_name: Some(entry.name.clone()),
                });
            }
        }

        // 2. Inspect headers and substitute handles only on strict rule matches.
        let mut rewritten_headers = Vec::with_capacity(headers.len());
        let mut injected_secrets = Vec::new();

        for (header_name, header_value) in headers {
            // Block raw secret exfiltration attempts via headers.
            for entry in &self.entries {
                if header_value.contains(entry.value.as_str()) {
                    return Err(RequestDenied {
                        reason: format!(
                            "raw secret material for '{}' is forbidden in client headers",
                            entry.name
                        ),
                        secret_name: Some(entry.name.clone()),
                    });
                }
            }

            let found_handles = find_known_handles(header_value, &self.by_handle);
            if found_handles.is_empty() {
                rewritten_headers.push((header_name.clone(), Zeroizing::new(header_value.clone())));
                continue;
            }

            if found_handles.len() > 1 {
                return Err(RequestDenied {
                    reason: format!(
                        "header '{}' contains multiple secret handles; refusing ambiguous substitution",
                        header_name
                    ),
                    secret_name: None,
                });
            }

            let entry = &self.entries[found_handles[0]];
            let matched_rule = entry.inject.iter().find(|rule| {
                rule_matches_request(
                    rule,
                    host,
                    method,
                    path_only,
                    header_name,
                    header_value,
                    &entry.handle,
                )
            });

            match matched_rule {
                Some(rule) => {
                    let prefix = rule.prefix.as_deref().unwrap_or("");
                    let mut real_header =
                        Zeroizing::new(String::with_capacity(prefix.len() + entry.value.len()));
                    real_header.push_str(prefix);
                    real_header.push_str(entry.value.as_str());
                    rewritten_headers.push((header_name.clone(), real_header));
                    if !injected_secrets.contains(&entry.name) {
                        injected_secrets.push(entry.name.clone());
                    }
                }
                None => {
                    return Err(RequestDenied {
                        reason: format!(
                            "secret '{}' is not authorized for {} {}{} in header '{}'",
                            entry.name, method, host, path_only, header_name
                        ),
                        secret_name: Some(entry.name.clone()),
                    });
                }
            }
        }

        Ok(AuthorizedRequest {
            headers: rewritten_headers,
            injected_secrets,
        })
    }
}

fn load_single_secret(
    secret_cfg: &SecretConfig,
    backend: &dyn SecretBackend,
) -> Result<Zeroizing<String>> {
    match &secret_cfg.source {
        SecretSource::EnvFile { path, key } => backend.read_env_file(Path::new(path), key),
        SecretSource::Keychain { service, account } => backend.read_keychain(service, account),
    }
}

/// Mint a cryptographically random opaque handle `tl_sec_<32 lowercase hex chars>`.
pub fn mint_opaque_handle() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|err| {
        TaintLockError::Vault(format!("OS CSPRNG failed while minting handle: {}", err))
    })?;
    let mut handle = String::with_capacity(HANDLE_LEN);
    handle.push_str(HANDLE_PREFIX);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(&mut handle, "{:02x}", byte);
    }
    Ok(handle)
}

fn find_known_handles(text: &str, by_handle: &BTreeMap<String, usize>) -> Vec<usize> {
    let mut matches = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i + HANDLE_LEN <= bytes.len() {
        if bytes[i..].starts_with(HANDLE_PREFIX.as_bytes()) {
            let candidate = &text[i..i + HANDLE_LEN];
            if let Some(&idx) = by_handle.get(candidate) {
                matches.push(idx);
                i += HANDLE_LEN;
                continue;
            }
        }
        i += 1;
    }
    matches
}

fn rule_matches_request(
    rule: &SecretInjectionRule,
    host: &str,
    method: &str,
    path_only: &str,
    header_name: &str,
    header_value: &str,
    handle: &str,
) -> bool {
    if rule.host != host {
        return false;
    }
    if !rule.methods.iter().any(|allowed| allowed == method) {
        return false;
    }
    if !path_matches_prefix(path_only, &rule.path_prefix) {
        return false;
    }
    if !rule.header.eq_ignore_ascii_case(header_name) {
        return false;
    }
    let expected_value = match &rule.prefix {
        Some(pfx) => format!("{}{}", pfx, handle),
        None => handle.to_string(),
    };
    header_value.trim() == expected_value
}

fn path_matches_prefix(request_path: &str, allowed_prefix: &str) -> bool {
    if !request_path.starts_with('/') {
        return false;
    }
    // Fail closed on path traversal segments or encoded dot-dot segments.
    let lower = request_path.to_ascii_lowercase();
    if request_path.split('/').any(|seg| seg == ".." || seg == ".")
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains('\\')
    {
        return false;
    }
    if allowed_prefix == "/" {
        return true;
    }
    if allowed_prefix.ends_with('/') {
        request_path.starts_with(allowed_prefix)
    } else {
        request_path == allowed_prefix
            || request_path
                .strip_prefix(allowed_prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}
