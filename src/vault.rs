use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use zeroize::Zeroizing;

use crate::config::{Config, InjectScheme, SecretConfig, SecretInjectionRule, SecretSource};
use crate::error::{Result, TaintLockError};
use crate::scrubber::{phantom_label, ScrubRuleSet};

/// Prefix for every session-bound opaque secret handle exposed to confined agents.
pub const HANDLE_PREFIX: &str = "tl_sec_";
/// Total ASCII length of `tl_sec_` plus 32 lowercase hex characters.
pub const HANDLE_LEN: usize = HANDLE_PREFIX.len() + 32;

/// Prefix of the session tokens of `taintlock run --vault`.
pub const PHANTOM_PREFIX: &str = "tlk_phantom_";
pub const PHANTOM_RANDOM_BYTES: usize = 20;
/// Total ASCII length of `tlk_phantom_` plus 40 lowercase hex characters.
pub const PHANTOM_LEN: usize = PHANTOM_PREFIX.len() + 2 * PHANTOM_RANDOM_BYTES;
/// How often a token that the session already has is minted again.
const MINT_TRIES: usize = 8;
/// The port of a rule without `port` in a vault session.
pub(crate) const DEFAULT_VAULT_PORT: u16 = 443;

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
    let mut pairs = env_file_pairs(content);
    let found = pairs.find(|(_, name, _)| *name == key);
    require_env_value(key, found.map(|(_, _, value)| value))
}

/// The value of `key`, if it was found and is not empty.
pub(crate) fn require_env_value(
    key: &str,
    found: Option<Zeroizing<String>>,
) -> Result<Zeroizing<String>> {
    match found {
        Some(value) if value.is_empty() => Err(TaintLockError::Vault(format!(
            "secret '{}' in env file is empty",
            key
        ))),
        Some(value) => Ok(value),
        None => Err(TaintLockError::Vault(format!(
            "secret key '{}' not found in env file",
            key
        ))),
    }
}

/// Every assignment of a `.env` file with its line number, in order.
pub(crate) fn env_file_pairs(
    content: &str,
) -> impl Iterator<Item = (usize, &str, Zeroizing<String>)> {
    content.lines().enumerate().filter_map(|(index, line)| {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return None;
        }
        let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        let (name, value) = line.split_once('=')?;
        let value = unquote_env_value(value.trim());
        Some((index + 1, name.trim(), value))
    })
}

/// The value that `raw` stands for, without its quotes and escapes.
pub(crate) fn unquote_env_value(raw: &str) -> Zeroizing<String> {
    let inside = |quote: char| raw.strip_prefix(quote)?.strip_suffix(quote);
    let Some(inner) = inside('"') else {
        return Zeroizing::new(inside('\'').unwrap_or(raw).to_string());
    };
    let mut value = Zeroizing::new(inner.to_string());
    for (escape, plain) in [
        ("\\n", "\n"),
        ("\\r", "\r"),
        ("\\t", "\t"),
        ("\\\"", "\""),
        ("\\\\", "\\"),
    ] {
        // It does not get longer, so the text does not move and leave copies behind.
        let mut next = Zeroizing::new(String::with_capacity(value.len()));
        for (index, part) in value.split(escape).enumerate() {
            if index > 0 {
                next.push_str(plain);
            }
            next.push_str(part);
        }
        value = next;
    }
    value
}

/// The kind of token a session hands to its command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenFormat {
    /// `tl_sec_`, the handle of a session without `--vault`.
    LegacyHandle,
    /// `tlk_phantom_`, the token of a session with `--vault`.
    Phantom,
}

/// Where a value was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretOrigin {
    EnvFile,
    Keychain,
    ParentEnv,
    DotenvImport,
}

/// A value to put under the vault's control, with the requests it may be used for.
pub struct VaultItem {
    pub name: String,
    pub value: Zeroizing<String>,
    pub inject: Vec<SecretInjectionRule>,
    pub origin: SecretOrigin,
}

impl fmt::Debug for VaultItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultItem")
            .field("name", &self.name)
            .field("value", &"<redacted>")
            .field("rule_count", &self.inject.len())
            .field("origin", &self.origin)
            .finish()
    }
}

struct VaultEntry {
    name: String,
    handle: String,
    value: Zeroizing<String>,
    inject: Vec<SecretInjectionRule>,
    origin: SecretOrigin,
}

impl fmt::Debug for VaultEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultEntry")
            .field("name", &self.name)
            .field("handle", &"<redacted>")
            .field("value", &"<redacted>")
            .field("rule_count", &self.inject.len())
            .field("origin", &self.origin)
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
    pub kind: DenialKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenialKind {
    /// A token or a secret stands where no rule allows it.
    Injection,
    /// A whole phantom token was recognised in an encoded form.
    EncodedPhantom,
}

impl DenialKind {
    pub fn event(self) -> &'static str {
        match self {
            Self::Injection => "secret_injection_denied",
            Self::EncodedPhantom => "phantom_exfil_attempt",
        }
    }
}

fn denied(reason: String, secret_name: Option<&str>) -> RequestDenied {
    RequestDenied {
        reason,
        secret_name: secret_name.map(str::to_string),
        kind: DenialKind::Injection,
    }
}

/// An outbound request as the vault sees it.
#[derive(Clone, Copy)]
pub struct RequestView<'a> {
    pub host: &'a str,
    /// `None` matches the port of every rule. It is for plaintext requests, where a planned swap is
    /// a reason to refuse.
    pub port: Option<u16>,
    pub method: &'a str,
    /// Origin-form, with the query.
    pub target: &'a str,
    pub headers: &'a [(String, String)],
    pub body: &'a [u8],
    /// Whether the policy lists the host as a model host.
    pub llm_host: bool,
}

/// One header value to replace, decided before anything is sent. It holds no secret and no token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedSwap {
    entry: usize,
    name: String,
    /// Position in the header list of the request the plan was made for.
    header: usize,
    form: SwapForm,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SwapForm {
    Prefixed(String),
    Basic { username: String },
}

impl PlannedSwap {
    pub fn secret_name(&self) -> &str {
        &self.name
    }
}

/// What the vault decided for a request. It holds no secret.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct RequestPlan {
    swaps: Vec<PlannedSwap>,
    /// The body with every phantom replaced by its label, if there was one.
    pub body: Option<Vec<u8>>,
    /// Names whose phantom was replaced in the body.
    pub labelled: Vec<String>,
}

impl fmt::Debug for RequestPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestPlan")
            .field("swaps", &self.swaps)
            .field("body_len", &self.body.as_ref().map(Vec::len))
            .field("labelled", &self.labelled)
            .finish()
    }
}

impl RequestPlan {
    pub fn swaps(&self) -> &[PlannedSwap] {
        &self.swaps
    }

    /// The names of the secrets the request would use, each once.
    pub fn credential_names(&self) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        for swap in &self.swaps {
            if !names.contains(&swap.name) {
                names.push(swap.name.clone());
            }
        }
        names
    }
}

/// In-memory session secret vault owned exclusively by the unsandboxed supervisor.
pub struct SecretVault {
    entries: Vec<VaultEntry>,
    by_handle: BTreeMap<String, usize>,
    by_name: BTreeMap<String, usize>,
    scrub_rules: Arc<ScrubRuleSet>,
    token_rules: Arc<ScrubRuleSet>,
    format: TokenFormat,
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
            scrub_rules: Arc::default(),
            token_rules: Arc::default(),
            format: TokenFormat::LegacyHandle,
        }
    }

    /// Load all secrets declared in `cfg.secrets` through `backend`, minting fresh
    /// session-bound opaque handles (`tl_sec_<32hex>`) and precomputing scrub patterns.
    pub fn load_from_config(cfg: &Config, backend: &dyn SecretBackend) -> Result<Self> {
        let mut items = Vec::with_capacity(cfg.secrets.len());
        for secret_cfg in &cfg.secrets {
            let (value, origin) = load_single_secret(secret_cfg, backend)?;
            if value.len() < 4 {
                return Err(TaintLockError::Vault(format!(
                    "secret '{}' is shorter than 4 bytes; refusing weak secret",
                    secret_cfg.name
                )));
            }
            items.push(VaultItem {
                name: secret_cfg.name.clone(),
                value,
                inject: secret_cfg.inject.clone(),
                origin,
            });
        }
        Self::from_items(items, TokenFormat::LegacyHandle)
    }

    /// Put `items` under the vault's control, each with a new token.
    pub fn from_items(items: Vec<VaultItem>, format: TokenFormat) -> Result<Self> {
        let mut entries = Vec::with_capacity(items.len());
        let mut by_handle = BTreeMap::new();
        let mut by_name = BTreeMap::new();
        for item in items {
            let handle = mint_unused(&by_handle, || match format {
                TokenFormat::LegacyHandle => mint_opaque_handle(),
                TokenFormat::Phantom => mint_phantom_token(),
            })?;
            let idx = entries.len();
            by_handle.insert(handle.clone(), idx);
            if by_name.insert(item.name.clone(), idx).is_some() {
                return Err(TaintLockError::Vault(format!(
                    "secret '{}' is loaded twice",
                    item.name
                )));
            }
            entries.push(VaultEntry {
                name: item.name,
                handle,
                value: item.value,
                inject: item.inject,
                origin: item.origin,
            });
        }

        let scrub_rules =
            ScrubRuleSet::from_secrets(entries.iter().map(|e| (e.name.as_str(), e.value.as_str())));
        let token_rules = match format {
            TokenFormat::LegacyHandle => ScrubRuleSet::empty(),
            TokenFormat::Phantom => ScrubRuleSet::from_tokens(
                entries.iter().map(|e| (e.name.as_str(), e.handle.as_str())),
            ),
        };
        Ok(Self {
            entries,
            by_handle,
            by_name,
            scrub_rules: Arc::new(scrub_rules),
            token_rules: Arc::new(token_rules),
            format,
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

    /// Rules that turn a phantom of this session into `[PHANTOM:<name>]`. Empty without `--vault`.
    pub(crate) fn token_rules(&self) -> Arc<ScrubRuleSet> {
        Arc::clone(&self.token_rules)
    }

    pub fn format(&self) -> TokenFormat {
        self.format
    }

    pub fn secret_count(&self) -> usize {
        self.entries.len()
    }

    /// Names and values, for checks that compare them with what the command can read.
    pub(crate) fn values(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries
            .iter()
            .map(|entry| (entry.name.as_str(), entry.value.as_str()))
    }

    /// How many entries no request can ever use.
    pub(crate) fn withhold_only_count(&self) -> usize {
        self.entries.iter().filter(|e| e.inject.is_empty()).count()
    }

    /// Whether any secret of this session may be used for `host`.
    pub(crate) fn has_binding_for(&self, host: &str) -> bool {
        let mut rules = self.entries.iter().flat_map(|entry| &entry.inject);
        rules.any(|rule| rule.host == host)
    }

    /// Whether a rule puts a secret into the header `name`.
    pub(crate) fn binds_header(&self, name: &str) -> bool {
        let mut rules = self.entries.iter().flat_map(|entry| &entry.inject);
        rules.any(|rule| rule.header.eq_ignore_ascii_case(name))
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
        let plan = self.plan_request(&RequestView {
            host,
            port: Some(DEFAULT_VAULT_PORT),
            method,
            target: target_path,
            headers,
            body,
            llm_host: false,
        })?;
        let mut rewritten: Vec<_> = headers
            .iter()
            .map(|(name, value)| (name.clone(), Zeroizing::new(value.clone())))
            .collect();
        for swap in plan.swaps() {
            rewritten[swap.header].1 = self.materialize(swap);
        }
        Ok(AuthorizedRequest {
            headers: rewritten,
            injected_secrets: plan.credential_names(),
        })
    }

    /// Decide which header values of a request are to be replaced. Nothing is replaced here, and
    /// neither the plan nor a denial holds a secret.
    pub fn plan_request(
        &self,
        request: &RequestView,
    ) -> std::result::Result<RequestPlan, RequestDenied> {
        match self.format {
            TokenFormat::LegacyHandle => self.plan_with_handles(request),
            TokenFormat::Phantom => self.plan_with_phantoms(request),
        }
    }

    /// The header value of a planned swap, with the secret in it. The buffer is made at its final
    /// size, so that no copy is left behind by growth, and wiped on drop.
    pub(crate) fn materialize(&self, swap: &PlannedSwap) -> Zeroizing<String> {
        let value = self.entries[swap.entry].value.as_str();
        match &swap.form {
            SwapForm::Prefixed(prefix) => concat_wiped(&[prefix, value]),
            SwapForm::Basic { username } => {
                let plain = concat_wiped(&[username, ":", value]);
                let mut text = Zeroizing::new(vec![0u8; BASIC.len() + plain.len().div_ceil(3) * 4]);
                text[..BASIC.len()].copy_from_slice(BASIC.as_bytes());
                let written = STANDARD
                    .encode_slice(plain.as_bytes(), &mut text[BASIC.len()..])
                    .expect("the buffer has the exact size of the Base64 text");
                debug_assert_eq!(BASIC.len() + written, text.len());
                let text = String::from_utf8(std::mem::take(&mut *text));
                Zeroizing::new(text.expect("Base64 is ASCII"))
            }
        }
    }

    /// The header index a swap applies to.
    pub(crate) fn swap_header(swap: &PlannedSwap) -> usize {
        swap.header
    }

    fn plan_with_handles(
        &self,
        request: &RequestView,
    ) -> std::result::Result<RequestPlan, RequestDenied> {
        // 1. Never allow minted handles or raw secret bytes inside URL paths/queries or bodies.
        for entry in &self.entries {
            let places: [(&[u8], &str); 2] = [
                (request.target.as_bytes(), "request target path or query"),
                (request.body, "request body"),
            ];
            for (text, place) in places {
                for (needle, what) in [
                    (entry.handle.as_bytes(), "secret handle"),
                    (entry.value.as_bytes(), "raw secret material"),
                ] {
                    if contains_subslice(text, needle) {
                        return Err(denied(
                            format!("{what} for '{}' is forbidden in {place}", entry.name),
                            Some(&entry.name),
                        ));
                    }
                }
            }
        }

        // 2. Inspect headers and plan a swap only on strict rule matches.
        let mut plan = RequestPlan::default();
        for (index, (name, value)) in request.headers.iter().enumerate() {
            // Block raw secret exfiltration attempts via headers.
            for entry in &self.entries {
                if value.contains(entry.value.as_str()) {
                    return Err(denied(
                        format!(
                            "raw secret material for '{}' is forbidden in client headers",
                            entry.name
                        ),
                        Some(&entry.name),
                    ));
                }
            }
            if let Some(swap) = self.plan_header(request, index, name, value)? {
                plan.swaps.push(swap);
            }
        }
        Ok(plan)
    }

    /// The swap for a header that holds a token of this session, or `None` for one that does not.
    fn plan_header(
        &self,
        request: &RequestView,
        index: usize,
        name: &str,
        value: &str,
    ) -> std::result::Result<Option<PlannedSwap>, RequestDenied> {
        let path_only = request.target.split('?').next().unwrap_or(request.target);
        let found = find_known_tokens(value, &self.by_handle);
        let (entry_index, basic) = match found.as_slice() {
            [] => match self.basic_token(name, value)? {
                Some((entry, username)) => (entry, Some(username)),
                None => return Ok(None),
            },
            [entry] => (*entry, None),
            _ => {
                return Err(denied(
                    format!(
                        "header '{name}' contains multiple secret handles; refusing ambiguous \
                         substitution"
                    ),
                    None,
                ))
            }
        };
        let entry = &self.entries[entry_index];
        let mut rules = entry
            .inject
            .iter()
            .filter(|rule| self.rule_covers(rule, request, path_only, name));
        let form = match basic {
            None => rules
                .find(|rule| {
                    let prefix = rule.prefix.as_deref().unwrap_or("");
                    let token = value.trim().strip_prefix(prefix);
                    rule.scheme == InjectScheme::Header && token == Some(entry.handle.as_str())
                })
                .map(|rule| SwapForm::Prefixed(rule.prefix.clone().unwrap_or_default())),
            Some(username) => rules
                .any(|rule| {
                    let user = rule.basic_username.as_ref();
                    rule.scheme == InjectScheme::BasicPassword
                        && user.is_none_or(|user| *user == username)
                })
                .then_some(SwapForm::Basic { username }),
        };
        match form {
            Some(form) => Ok(Some(PlannedSwap {
                entry: entry_index,
                name: entry.name.clone(),
                header: index,
                form,
            })),
            None => {
                let port = match self.format {
                    TokenFormat::LegacyHandle => String::new(),
                    TokenFormat::Phantom => request
                        .port
                        .map_or(String::new(), |port| format!(":{port}")),
                };
                // A path of a vault session can carry text of an attacker, so it is left out there.
                let path = match self.format {
                    TokenFormat::LegacyHandle => path_only,
                    TokenFormat::Phantom => "",
                };
                Err(denied(
                    format!(
                        "secret '{}' is not authorized for {} {}{port}{path} in header '{name}'",
                        entry.name, request.method, request.host
                    ),
                    Some(&entry.name),
                ))
            }
        }
    }

    /// The entry and the user name of a Basic credential whose password is a token.
    fn basic_token(
        &self,
        header: &str,
        value: &str,
    ) -> std::result::Result<Option<(usize, String)>, RequestDenied> {
        let phantom = self.format == TokenFormat::Phantom;
        let uses_basic = phantom
            || self
                .entries
                .iter()
                .flat_map(|entry| &entry.inject)
                .any(|rule| rule.scheme == InjectScheme::BasicPassword);
        if !uses_basic || !header.to_ascii_lowercase().ends_with("authorization") {
            return Ok(None);
        }
        let Some(decoded) = decode_basic(value) else {
            return Ok(None);
        };
        let found = find_known_tokens(&decoded, &self.by_handle);
        let Some(&entry) = found.first() else {
            return Ok(None);
        };
        let whole = decoded
            .split_once(':')
            .filter(|(_, password)| *password == self.entries[entry].handle);
        match whole {
            Some((user, _)) if found.len() == 1 => Ok(Some((entry, user.to_string()))),
            _ => Err(denied(
                format!("the Basic credential in header '{header}' is not exactly user:token"),
                Some(&self.entries[entry].name),
            )),
        }
    }

    /// Whether everything a rule says except the header value holds for the request.
    fn rule_covers(
        &self,
        rule: &SecretInjectionRule,
        request: &RequestView,
        path_only: &str,
        header: &str,
    ) -> bool {
        let port = match self.format {
            TokenFormat::LegacyHandle => rule.port,
            TokenFormat::Phantom => Some(rule.port.unwrap_or(DEFAULT_VAULT_PORT)),
        };
        rule.host == request.host
            && port.is_none_or(|port| request.port.is_none_or(|used| used == port))
            && rule.methods.iter().any(|method| method == request.method)
            && path_matches_prefix(path_only, &rule.path_prefix)
            && rule.header.eq_ignore_ascii_case(header)
    }

    fn plan_with_phantoms(
        &self,
        request: &RequestView,
    ) -> std::result::Result<RequestPlan, RequestDenied> {
        self.refuse_secret_in(request.target.as_bytes(), "the request target")?;
        self.refuse_phantom_in(request.target.as_bytes(), "the request target")?;

        let mut plan = RequestPlan::default();
        self.refuse_secret_in(request.body, "the request body")?;
        let labelled = match request.llm_host {
            true => self.label_body(request)?,
            false => None,
        };
        if let Some((body, names)) = labelled {
            self.refuse_phantom_in(&body, "the request body")?;
            plan.body = Some(body);
            plan.labelled = names;
        } else {
            self.refuse_phantom_in(request.body, "the request body")?;
        }

        for (index, (name, value)) in request.headers.iter().enumerate() {
            let place = "a request header";
            self.refuse_phantom_in(name.as_bytes(), place)?;
            self.refuse_secret_in(name.as_bytes(), place)?;
            self.refuse_secret_in(value.as_bytes(), place)?;
            if let Some(decoded) = decode_basic(value) {
                self.refuse_secret_in(decoded.as_bytes(), place)?;
            }
            match self.plan_header(request, index, name, value)? {
                Some(swap) if plan.swaps.iter().any(|other| other.entry == swap.entry) => {
                    return Err(denied(
                        format!("the token of '{}' is in more than one header", swap.name),
                        Some(&swap.name),
                    ));
                }
                Some(swap) => plan.swaps.push(swap),
                None => self.refuse_phantom_in(value.as_bytes(), place)?,
            }
        }
        Ok(plan)
    }

    /// Refuse a text that holds a secret in any form the scrubber knows.
    fn refuse_secret_in(&self, text: &[u8], place: &str) -> std::result::Result<(), RequestDenied> {
        for view in decoded_views(text) {
            if let Some(name) = self.scrub_rules.first_match(&view) {
                return Err(denied(
                    format!("raw secret material for '{name}' is forbidden in {place}"),
                    Some(name),
                ));
            }
        }
        Ok(())
    }

    /// Refuse a text that holds a whole phantom of this session, as it is or encoded.
    fn refuse_phantom_in(
        &self,
        text: &[u8],
        place: &str,
    ) -> std::result::Result<(), RequestDenied> {
        for entry in &self.entries {
            if contains_subslice(text, entry.handle.as_bytes()) {
                return Err(denied(
                    format!("the token of '{}' is forbidden in {place}", entry.name),
                    Some(&entry.name),
                ));
            }
        }
        for view in decoded_views(text) {
            if let Some(name) = self.token_rules.first_match(&view) {
                return Err(RequestDenied {
                    reason: format!("an encoded token of '{name}' is forbidden in {place}"),
                    secret_name: Some(name.to_string()),
                    kind: DenialKind::EncodedPhantom,
                });
            }
        }
        Ok(())
    }

    /// The body for a model host with each phantom replaced by its label, or `None` if it has none.
    fn label_body(
        &self,
        request: &RequestView,
    ) -> std::result::Result<Option<LabelledBody>, RequestDenied> {
        let found: Vec<_> = self
            .entries
            .iter()
            .filter(|entry| contains_subslice(request.body, entry.handle.as_bytes()))
            .collect();
        let Some(first) = found.first() else {
            return Ok(None);
        };
        let refuse = |what: &str| {
            denied(
                format!(
                    "the token of '{}' is in a request body that {what}",
                    first.name
                ),
                Some(&first.name),
            )
        };
        let header = |wanted: &str| {
            let mut headers = request.headers.iter();
            headers.find(|(name, _)| name.eq_ignore_ascii_case(wanted))
        };
        let media_type = header("content-type").and_then(|(_, value)| value.split(';').next());
        if !media_type.is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/json")) {
            return Err(refuse("is not application/json"));
        }
        if header("content-encoding").is_some() {
            return Err(refuse("has a Content-Encoding"));
        }
        let text = std::str::from_utf8(request.body).map_err(|_| refuse("is not UTF-8"))?;
        let mut text = text.to_string();
        for entry in &found {
            text = text.replace(entry.handle.as_str(), &phantom_label(&entry.name));
        }
        serde_json::from_str::<serde::de::IgnoredAny>(&text)
            .map_err(|_| refuse("is not valid JSON"))?;
        let names = found.iter().map(|entry| entry.name.clone()).collect();
        Ok(Some((text.into_bytes(), names)))
    }
}

/// A request body, and the names whose tokens were replaced in it.
type LabelledBody = (Vec<u8>, Vec<String>);

const BASIC: &str = "Basic ";

/// Join `parts` in a buffer of exactly their size.
fn concat_wiped(parts: &[&str]) -> Zeroizing<String> {
    let size = parts.iter().map(|part| part.len()).sum();
    let mut text = Zeroizing::new(String::with_capacity(size));
    parts.iter().for_each(|part| text.push_str(part));
    text
}

/// The text inside a `Basic` credential.
fn decode_basic(value: &str) -> Option<Zeroizing<String>> {
    let (scheme, encoded) = value.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let bytes = STANDARD.decode(encoded.trim()).ok()?;
    match String::from_utf8(bytes) {
        Ok(text) => Some(Zeroizing::new(text)),
        Err(err) => {
            drop(Zeroizing::new(err.into_bytes()));
            None
        }
    }
}

/// How many layers of percent and JSON escapes are taken off a text before it is searched.
const ESCAPE_LAYERS: usize = 3;

/// The text itself and the text with percent escapes and JSON `\u` escapes taken off.
fn decoded_views(text: &[u8]) -> Vec<Zeroizing<Vec<u8>>> {
    let mut views = vec![Zeroizing::new(text.to_vec())];
    for _ in 0..ESCAPE_LAYERS {
        let last = views.last().expect("the list starts with the text");
        match unescaped(last) {
            Some(next) => views.push(next),
            None => break,
        }
    }
    views
}

/// `text` without one layer of escapes, or `None` if it has none.
fn unescaped(text: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let digits = |from: usize, count: usize| -> Option<u32> {
        let digits = std::str::from_utf8(text.get(from..from + count)?).ok()?;
        let plain = digits.bytes().all(|b| b.is_ascii_hexdigit());
        plain.then(|| u32::from_str_radix(digits, 16).ok())?
    };
    let mut out = Zeroizing::new(Vec::with_capacity(text.len()));
    let mut changed = false;
    let mut pos = 0;
    while pos < text.len() {
        let (byte, used) = match text[pos] {
            b'%' => (digits(pos + 1, 2), 3),
            b'\\' if text.get(pos + 1) == Some(&b'u') => {
                (digits(pos + 2, 4).filter(|code| *code < 0x80), 6)
            }
            _ => (None, 1),
        };
        match byte.and_then(|code| u8::try_from(code).ok()) {
            Some(byte) => {
                out.push(byte);
                changed = true;
                pos += used;
            }
            None => {
                out.push(text[pos]);
                pos += 1;
            }
        }
    }
    changed.then_some(out)
}

fn load_single_secret(
    secret_cfg: &SecretConfig,
    backend: &dyn SecretBackend,
) -> Result<(Zeroizing<String>, SecretOrigin)> {
    Ok(match &secret_cfg.source {
        SecretSource::EnvFile { path, key } => (
            backend.read_env_file(Path::new(path), key)?,
            SecretOrigin::EnvFile,
        ),
        SecretSource::Keychain { service, account } => (
            backend.read_keychain(service, account)?,
            SecretOrigin::Keychain,
        ),
        SecretSource::Env { .. } => {
            return Err(TaintLockError::CliUsage(format!(
                "secret '{}' has a source of type env, which needs --vault or vault.enabled",
                secret_cfg.name
            )))
        }
    })
}

/// Mint a token the session does not have yet.
fn mint_unused(
    taken: &BTreeMap<String, usize>,
    mut mint: impl FnMut() -> Result<String>,
) -> Result<String> {
    for _ in 0..MINT_TRIES {
        let token = mint()?;
        if !taken.contains_key(&token) {
            return Ok(token);
        }
    }
    Err(TaintLockError::Vault(
        "could not mint a token that this session does not have yet".to_string(),
    ))
}

/// Mint the random token `tlk_phantom_<40 lowercase hex chars>`.
pub fn mint_phantom_token() -> Result<String> {
    mint_token::<PHANTOM_RANDOM_BYTES>(PHANTOM_PREFIX)
}

/// Mint a cryptographically random opaque handle `tl_sec_<32 lowercase hex chars>`.
pub fn mint_opaque_handle() -> Result<String> {
    mint_token::<16>(HANDLE_PREFIX)
}

fn mint_token<const N: usize>(prefix: &str) -> Result<String> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|err| {
        TaintLockError::Vault(format!("OS CSPRNG failed while minting handle: {}", err))
    })?;
    let mut handle = String::with_capacity(prefix.len() + 2 * N);
    handle.push_str(prefix);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(&mut handle, "{:02x}", byte);
    }
    Ok(handle)
}

/// The entries whose token stands in `text`, in order.
fn find_known_tokens(text: &str, by_handle: &BTreeMap<String, usize>) -> Vec<usize> {
    let mut matches = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let token = [(HANDLE_PREFIX, HANDLE_LEN), (PHANTOM_PREFIX, PHANTOM_LEN)]
            .into_iter()
            .filter(|(prefix, _)| bytes[i..].starts_with(prefix.as_bytes()))
            .find_map(|(_, len)| Some((*by_handle.get(text.get(i..i + len)?)?, len)));
        match token {
            Some((entry, len)) => {
                matches.push(entry);
                i += len;
            }
            None => i += 1,
        }
    }
    matches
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

#[cfg(test)]
mod tests {
    use super::*;

    const VALUE: &str = "fixture-value-0001";

    fn rule(header: &str, prefix: Option<&str>) -> SecretInjectionRule {
        SecretInjectionRule {
            host: "api.fixture.invalid".to_string(),
            methods: vec!["GET".to_string(), "POST".to_string()],
            path_prefix: "/v1/".to_string(),
            header: header.to_string(),
            prefix: prefix.map(str::to_string),
            scheme: InjectScheme::Header,
            basic_username: None,
            port: None,
        }
    }

    fn vault(format: TokenFormat, rules: Vec<SecretInjectionRule>) -> SecretVault {
        let item = |name: &str, value: &str, inject| VaultItem {
            name: name.to_string(),
            value: Zeroizing::new(value.to_string()),
            inject,
            origin: SecretOrigin::ParentEnv,
        };
        let items = vec![
            item("FIRST", VALUE, rules),
            item("SECOND", "fixture-value-0002", vec![rule("X-Key", None)]),
        ];
        SecretVault::from_items(items, format).unwrap()
    }

    fn view(headers: &[(String, String)]) -> RequestView<'_> {
        RequestView {
            host: "api.fixture.invalid",
            port: Some(443),
            method: "POST",
            target: "/v1/x",
            headers,
            body: b"",
            llm_host: false,
        }
    }

    fn field(name: &str, value: impl Into<String>) -> Vec<(String, String)> {
        vec![(name.to_string(), value.into())]
    }

    #[test]
    fn u1_tokens_have_their_format_and_do_not_repeat() {
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..10_000 {
            let token = mint_phantom_token().unwrap();
            let random = token.strip_prefix(PHANTOM_PREFIX).unwrap();
            assert_eq!(token.len(), 52);
            assert!(random
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
            assert!(seen.insert(token));
        }
    }

    #[test]
    fn u1_a_repeated_token_is_minted_again_a_few_times() {
        let taken = BTreeMap::from([("a".to_string(), 0)]);
        for (repeats, minted) in [(0, true), (7, true), (8, false)] {
            let mut calls = 0;
            let token = mint_unused(&taken, || {
                calls += 1;
                Ok(if calls > repeats { "b" } else { "a" }.to_string())
            });
            assert_eq!(token.is_ok(), minted, "{repeats}");
            assert!(calls <= MINT_TRIES);
        }
        let failed = mint_unused(&taken, || Err(TaintLockError::Vault("no random".into())));
        assert!(failed.is_err());
    }

    #[test]
    fn u2_tokens_are_found_at_every_offset_and_look_alikes_are_not() {
        for format in [TokenFormat::Phantom, TokenFormat::LegacyHandle] {
            let vault = vault(format, Vec::new());
            let token = &vault.entries[0].handle;
            let other = &vault.entries[1].handle;
            for lead in 0..60 {
                let text = format!("{}{token}{}", "t".repeat(lead), "k".repeat(lead % 7));
                assert_eq!(find_known_tokens(&text, &vault.by_handle), [0]);
            }
            assert_eq!(
                find_known_tokens(&format!("{other}{token}"), &vault.by_handle),
                [1, 0]
            );
            let upper = token.to_uppercase();
            let end = if token.ends_with('0') { "1" } else { "0" };
            let changed = format!("{}{end}", &token[..token.len() - 1]);
            for text in [
                &upper,
                &changed,
                &token[1..],
                &token[..token.len() - 1],
                "é",
                "",
            ] {
                assert!(
                    find_known_tokens(text, &vault.by_handle).is_empty(),
                    "{text}"
                );
            }
            let wide = format!("{}é", &token[..token.len() - 1]);
            assert!(find_known_tokens(&wide, &vault.by_handle).is_empty());
        }
    }

    #[test]
    fn u3_a_plan_matches_every_part_of_a_rule_and_has_no_secret() {
        let mut with_port = rule("Authorization", Some("Bearer "));
        with_port.port = Some(8443);
        let vault = vault(TokenFormat::Phantom, vec![with_port]);
        let token = vault.handle_for("FIRST").unwrap().to_string();
        let headers = field("authorization", format!("Bearer {token}"));
        let good = RequestView {
            port: Some(8443),
            ..view(&headers)
        };
        let plan = vault.plan_request(&good).unwrap();
        assert_eq!(plan.credential_names(), ["FIRST"]);
        let shown = format!("{plan:?}");
        assert!(
            !shown.contains(VALUE) && !shown.contains(PHANTOM_PREFIX),
            "{shown}"
        );
        assert_eq!(
            vault.materialize(&plan.swaps()[0]).as_str(),
            format!("Bearer {VALUE}")
        );
        for bad in [
            RequestView {
                port: Some(443),
                ..good
            },
            RequestView {
                host: "other.invalid",
                ..good
            },
            RequestView {
                method: "PUT",
                ..good
            },
            RequestView {
                target: "/v2/x",
                ..good
            },
            RequestView {
                headers: &field("X-Key", token.clone()),
                ..good
            },
            RequestView {
                headers: &field("Authorization", token.clone()),
                ..good
            },
            RequestView {
                headers: &field("Authorization", format!("bearer {token}")),
                ..good
            },
        ] {
            let denied = vault.plan_request(&bad).unwrap_err();
            assert_eq!(denied.kind, DenialKind::Injection);
            assert_eq!(denied.secret_name.as_deref(), Some("FIRST"));
            assert!(!denied.reason.contains(&token) && !denied.reason.contains(VALUE));
        }
        // The same token in two headers is not a request that a rule describes.
        let twice = [headers.clone(), headers.clone()].concat();
        assert!(vault
            .plan_request(&RequestView {
                headers: &twice,
                ..good
            })
            .is_err());
    }

    #[test]
    fn u4_a_basic_credential_is_exactly_user_and_token() {
        let basic = |user: Option<&str>| SecretInjectionRule {
            scheme: InjectScheme::BasicPassword,
            basic_username: user.map(str::to_string),
            ..rule("Authorization", None)
        };
        let vault = vault(TokenFormat::Phantom, vec![basic(Some("user"))]);
        let token = vault.handle_for("FIRST").unwrap().to_string();
        let plan = |vault: &SecretVault, plain: &[u8]| {
            let value = format!("Basic {}", STANDARD.encode(plain));
            vault.plan_request(&view(&field("Authorization", value)))
        };
        let good = plan(&vault, format!("user:{token}").as_bytes()).unwrap();
        let sent = vault.materialize(&good.swaps()[0]);
        let expected = STANDARD.encode(format!("user:{VALUE}"));
        assert_eq!(sent.as_str(), format!("Basic {expected}"));

        for plain in [
            format!("other:{token}"),
            format!(":{token}"),
            format!("user:{token}x"),
            format!("user:x{token}"),
            format!("user:{token}:"),
            format!("user:a:{token}"),
            format!("{token}:user"),
            format!("{token}:{token}"),
            token.clone(),
            format!("user:{VALUE}"),
        ] {
            assert!(plan(&vault, plain.as_bytes()).is_err(), "{plain}");
        }
        // What is not Base64 or not text has no token to swap, and a whole one in it is refused.
        let broken = format!("Basic {}", STANDARD.encode(format!("user:{token}")));
        for value in [format!("{broken}!"), broken.replace("Basic ", "Basic  ")] {
            let planned = vault.plan_request(&view(&field("Authorization", value)));
            assert!(planned.map_or(true, |plan| plan.swaps().len() == 1));
        }
        let text = [b"user:\xff".as_slice(), token.as_bytes()].concat();
        assert!(plan(&vault, &text).is_err());

        let any = super::tests::vault(TokenFormat::Phantom, vec![basic(None)]);
        let token = any.handle_for("FIRST").unwrap();
        assert!(plan(&any, format!("whoever:{token}").as_bytes()).is_ok());
    }

    /// The decision as it was made before there were plans, to compare with.
    fn before_plans(
        vault: &SecretVault,
        host: &str,
        method: &str,
        target_path: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> std::result::Result<AuthorizedRequest, RequestDenied> {
        let path_only = target_path.split('?').next().unwrap_or(target_path);

        // 1. Refuse minted handles and raw secret bytes inside URL paths/queries and bodies.
        for entry in &vault.entries {
            if target_path.contains(entry.handle.as_str()) {
                return Err(RequestDenied {
                    reason: format!(
                        "secret handle for '{}' is forbidden in request target path or query",
                        entry.name
                    ),
                    secret_name: Some(entry.name.clone()),
                    kind: DenialKind::Injection,
                });
            }
            if target_path.contains(entry.value.as_str()) {
                return Err(RequestDenied {
                    reason: format!(
                        "raw secret material for '{}' is forbidden in request target path or query",
                        entry.name
                    ),
                    secret_name: Some(entry.name.clone()),
                    kind: DenialKind::Injection,
                });
            }
            if contains_subslice(body, entry.handle.as_bytes()) {
                return Err(RequestDenied {
                    reason: format!(
                        "secret handle for '{}' is forbidden in request body",
                        entry.name
                    ),
                    secret_name: Some(entry.name.clone()),
                    kind: DenialKind::Injection,
                });
            }
            if contains_subslice(body, entry.value.as_bytes()) {
                return Err(RequestDenied {
                    reason: format!(
                        "raw secret material for '{}' is forbidden in request body",
                        entry.name
                    ),
                    secret_name: Some(entry.name.clone()),
                    kind: DenialKind::Injection,
                });
            }
        }

        // 2. Inspect headers and substitute handles only on strict rule matches.
        let mut rewritten_headers = Vec::with_capacity(headers.len());
        let mut injected_secrets = Vec::new();

        for (header_name, header_value) in headers {
            // Block raw secret exfiltration attempts via headers.
            for entry in &vault.entries {
                if header_value.contains(entry.value.as_str()) {
                    return Err(RequestDenied {
                        reason: format!(
                            "raw secret material for '{}' is forbidden in client headers",
                            entry.name
                        ),
                        secret_name: Some(entry.name.clone()),
                        kind: DenialKind::Injection,
                    });
                }
            }

            let found_handles = find_known_tokens(header_value, &vault.by_handle);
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
                    kind: DenialKind::Injection,
                });
            }

            let entry = &vault.entries[found_handles[0]];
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
                        kind: DenialKind::Injection,
                    });
                }
            }
        }

        Ok(AuthorizedRequest {
            headers: rewritten_headers,
            injected_secrets,
        })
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
        let expected = format!("{}{handle}", rule.prefix.as_deref().unwrap_or(""));
        rule.host == host
            && rule.methods.iter().any(|allowed| allowed == method)
            && path_matches_prefix(path_only, &rule.path_prefix)
            && rule.header.eq_ignore_ascii_case(header_name)
            && header_value.trim() == expected
    }

    #[test]
    fn u5_handles_are_judged_as_before_there_were_plans() {
        let vault = vault(
            TokenFormat::LegacyHandle,
            vec![rule("Authorization", Some("Bearer ")), rule("X-Key", None)],
        );
        let handles: Vec<_> = vault
            .entries
            .iter()
            .map(|entry| entry.handle.clone())
            .collect();
        let mut state = 1u64;
        let mut pick = |count: usize| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            (state >> 33) as usize % count
        };
        let (mut allowed, mut denied) = (0, 0);
        for _ in 0..5_000 {
            let parts = [
                handles[0].clone(),
                handles[1].clone(),
                VALUE.to_string(),
                "plain".to_string(),
                String::new(),
            ];
            let host = ["api.fixture.invalid", "other.invalid"][pick(8) / 7];
            let method = ["GET", "POST", "PUT"][pick(8) / 3];
            let target = match pick(12) {
                0 => format!("/v1/{}", parts[pick(5)]),
                1 => format!("/v1/x?q={}", parts[pick(5)]),
                2 => "/v1/../x".to_string(),
                3 => "/v2/x".to_string(),
                _ => "/v1/x".to_string(),
            };
            let headers: Vec<_> = (0..pick(4))
                .map(|_| {
                    let name = ["Authorization", "x-key", "X-Other"][pick(3)];
                    let value = match pick(6) {
                        0 => format!("Bearer {}", parts[pick(5)]),
                        1 => format!(" {} ", parts[pick(5)]),
                        2 => format!("{} {}", parts[pick(5)], parts[pick(5)]),
                        3 => format!("Basic {}", STANDARD.encode(&parts[pick(5)])),
                        4 => format!("Bearer {}", parts[pick(2)]),
                        _ => parts[pick(5)].clone(),
                    };
                    (name.to_string(), value)
                })
                .collect();
            let body = match pick(6) {
                0 => parts[pick(5)].clone(),
                _ => "body".to_string(),
            };
            let old = before_plans(&vault, host, method, &target, &headers, body.as_bytes());
            let new = vault.authorize_and_rewrite_request(
                host,
                method,
                &target,
                &headers,
                body.as_bytes(),
            );
            match (old, new) {
                (Ok(old), Ok(new)) => {
                    assert_eq!(old.headers, new.headers);
                    assert_eq!(old.injected_secrets, new.injected_secrets);
                    allowed += usize::from(!new.injected_secrets.is_empty());
                }
                (Err(old), Err(new)) => {
                    assert_eq!(old.reason, new.reason);
                    assert_eq!(old.secret_name, new.secret_name);
                    denied += 1;
                }
                (old, new) => panic!("{old:?} became {new:?} for {method} {target} {headers:?}"),
            }
        }
        assert!(allowed > 50 && denied > 50, "{allowed} {denied}");
    }

    #[test]
    fn u11_nothing_of_the_vault_prints_a_value_or_a_token() {
        let vault = vault(
            TokenFormat::Phantom,
            vec![rule("Authorization", Some("Bearer "))],
        );
        let token = vault.handle_for("FIRST").unwrap().to_string();
        let item = VaultItem {
            name: "FIRST".to_string(),
            value: Zeroizing::new(VALUE.to_string()),
            inject: Vec::new(),
            origin: SecretOrigin::ParentEnv,
        };
        let headers = field("Authorization", format!("Bearer {token}"));
        let request = view(&headers);
        let plan = vault.plan_request(&request).unwrap();
        let rewritten = AuthorizedRequest {
            headers: vec![("A".to_string(), Zeroizing::new(VALUE.to_string()))],
            injected_secrets: Vec::new(),
        };
        for text in [
            format!("{vault:?}"),
            format!("{:?}", vault.entries),
            format!("{item:?}"),
            format!("{plan:?}"),
            format!("{rewritten:?}"),
            format!("{:?}", vault.scrub_rules()),
            format!("{:?}", vault.token_rules()),
        ] {
            assert!(
                !text.contains(VALUE) && !text.contains(PHANTOM_PREFIX),
                "{text}"
            );
        }
    }
}
