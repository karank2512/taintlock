use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{Result, TaintLockError};
use crate::timeutil::now_utc_rfc3339;

pub const SUPPORTED_LOCKFILE_VERSION: u32 = 1;
pub const SHA256_PREFIX: &str = "sha256:";

/// Canonical representation of a single MCP tool entry from a `tools/list` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpToolDefinition {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockedMcpServer {
    pub pinned_at: String,
    pub tool_count: usize,
    pub tools_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lockfile {
    pub version: u32,
    pub servers: BTreeMap<String, LockedMcpServer>,
}

impl Default for Lockfile {
    fn default() -> Self {
        Self::new()
    }
}

impl Lockfile {
    pub fn new() -> Self {
        Self {
            version: SUPPORTED_LOCKFILE_VERSION,
            servers: BTreeMap::new(),
        }
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path).map_err(|err| TaintLockError::io(path, err))?;
        Self::from_json_str(&raw)
    }

    pub fn from_json_str(raw: &str) -> Result<Self> {
        if raw.trim().is_empty() {
            return Err(TaintLockError::LockfileParse(
                "lockfile is empty".to_string(),
            ));
        }
        let lockfile: Self = serde_json::from_str(raw)
            .map_err(|err| TaintLockError::LockfileParse(err.to_string()))?;
        lockfile.validate()?;
        Ok(lockfile)
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != SUPPORTED_LOCKFILE_VERSION {
            return Err(TaintLockError::LockfileValidation(format!(
                "unsupported lockfile version {}; expected {}",
                self.version, SUPPORTED_LOCKFILE_VERSION
            )));
        }

        for (server_name, entry) in &self.servers {
            if server_name.is_empty()
                || !server_name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
            {
                return Err(TaintLockError::LockfileValidation(format!(
                    "invalid server name '{}' in lockfile",
                    server_name
                )));
            }
            if entry.pinned_at.trim().is_empty() {
                return Err(TaintLockError::LockfileValidation(format!(
                    "lockfile entry '{}' has empty pinned_at timestamp",
                    server_name
                )));
            }
            validate_prefixed_sha256(&entry.tools_sha256).map_err(|reason| {
                TaintLockError::LockfileValidation(format!(
                    "lockfile entry '{}' has invalid tools_sha256: {}",
                    server_name, reason
                ))
            })?;
        }
        Ok(())
    }

    /// Pin an MCP server's canonicalized `tools/list` digest using the current UTC timestamp.
    pub fn pin_server(
        &mut self,
        server_name: impl Into<String>,
        tools: &[McpToolDefinition],
    ) -> Result<LockedMcpServer> {
        self.pin_server_at(server_name, tools, now_utc_rfc3339())
    }

    /// Pin an MCP server's canonicalized `tools/list` digest with an explicit timestamp (useful for deterministic tests).
    pub fn pin_server_at(
        &mut self,
        server_name: impl Into<String>,
        tools: &[McpToolDefinition],
        pinned_at: String,
    ) -> Result<LockedMcpServer> {
        let server_name = server_name.into();
        let digest = hash_mcp_tools(tools)?;
        let entry = LockedMcpServer {
            pinned_at,
            tool_count: tools.len(),
            tools_sha256: digest,
        };
        self.servers.insert(server_name, entry.clone());
        self.validate()?;
        Ok(entry)
    }

    /// Verify a live `tools/list` payload against the pinned SHA-256 digest in this lockfile.
    pub fn verify_server_tools(
        &self,
        server_name: &str,
        tools: &[McpToolDefinition],
    ) -> Result<()> {
        let pinned = self.servers.get(server_name).ok_or_else(|| {
            TaintLockError::LockfileValidation(format!(
                "MCP server '{}' is not pinned in taintlock.lock",
                server_name
            ))
        })?;
        let actual = hash_mcp_tools(tools)?;
        if pinned.tools_sha256 != actual {
            return Err(TaintLockError::LockfileMismatch {
                server: server_name.to_string(),
                expected: pinned.tools_sha256.clone(),
                actual,
            });
        }
        if pinned.tool_count != tools.len() {
            return Err(TaintLockError::LockfileValidation(format!(
                "lockfile tool_count mismatch for '{}': expected {}, got {}",
                server_name,
                pinned.tool_count,
                tools.len()
            )));
        }
        Ok(())
    }

    /// Serialize this lockfile as deterministic canonical JSON.
    pub fn to_canonical_json(&self) -> Result<String> {
        self.validate()?;
        let val = serde_json::to_value(self)
            .map_err(|err| TaintLockError::LockfileParse(err.to_string()))?;
        canonical_json_string(&val)
    }

    /// Write canonical JSON plus trailing newline to disk.
    pub fn write_to_file(&self, path: &Path) -> Result<()> {
        let mut serialized = self.to_canonical_json()?;
        serialized.push('\n');
        fs::write(path, serialized).map_err(|err| TaintLockError::io(path, err))
    }
}

/// Recursively sort all JSON object keys lexicographically so serialization is deterministic.
pub fn canonicalize_json_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted: BTreeMap<&String, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k, canonicalize_json_value(v));
            }
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.clone(), v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json_value).collect()),
        other => other.clone(),
    }
}

/// Serialize any JSON value into compact canonical JSON with recursively sorted object keys.
pub fn canonical_json_string(value: &Value) -> Result<String> {
    let canonical = canonicalize_json_value(value);
    serde_json::to_string(&canonical).map_err(|err| TaintLockError::LockfileParse(err.to_string()))
}

/// Canonicalize a list of MCP tools by sorting on `name` (failing closed on duplicates)
/// and recursively sorting all keys inside `inputSchema`.
pub fn canonical_mcp_tools_json(tools: &[McpToolDefinition]) -> Result<String> {
    let mut seen_names = BTreeSet::new();
    let mut ordered: Vec<&McpToolDefinition> = Vec::with_capacity(tools.len());
    for tool in tools {
        if tool.name.trim().is_empty() {
            return Err(TaintLockError::LockfileValidation(
                "MCP tool definition has empty name".to_string(),
            ));
        }
        if !seen_names.insert(tool.name.as_str()) {
            return Err(TaintLockError::LockfileValidation(format!(
                "duplicate MCP tool name '{}' in tools/list",
                tool.name
            )));
        }
        ordered.push(tool);
    }

    ordered.sort_by(|a, b| a.name.cmp(&b.name));

    let normalized: Vec<Value> = ordered
        .into_iter()
        .map(|tool| {
            let mut obj = Map::new();
            obj.insert(
                "description".to_string(),
                Value::String(tool.description.clone()),
            );
            obj.insert(
                "inputSchema".to_string(),
                canonicalize_json_value(&tool.input_schema),
            );
            obj.insert("name".to_string(), Value::String(tool.name.clone()));
            Value::Object(obj)
        })
        .collect();

    let root = Value::Array(normalized);
    canonical_json_string(&root)
}

/// Compute `sha256:<64-lowercase-hex>` over canonicalized MCP `tools/list` definitions.
pub fn hash_mcp_tools(tools: &[McpToolDefinition]) -> Result<String> {
    let canonical = canonical_mcp_tools_json(tools)?;
    Ok(format!(
        "{}{}",
        SHA256_PREFIX,
        sha256_hex(canonical.as_bytes())
    ))
}

/// Compute lowercase hexadecimal SHA-256 over arbitrary bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

pub(crate) fn lowercase_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", byte);
    }
    out
}

/// Verify a `sha256:<64-lowercase-hex>` string format.
pub fn validate_prefixed_sha256(value: &str) -> std::result::Result<(), String> {
    let Some(hex_part) = value.strip_prefix(SHA256_PREFIX) else {
        return Err("missing 'sha256:' prefix".to_string());
    };
    validate_raw_sha256_hex(hex_part)
}

/// Verify a bare 64-character lowercase hexadecimal SHA-256 string.
pub fn validate_raw_sha256_hex(hex: &str) -> std::result::Result<(), String> {
    if hex.len() != 64 {
        return Err(format!("expected 64 hex chars, got {}", hex.len()));
    }
    if !hex
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("must contain only lowercase hex digits [0-9a-f]".to_string());
    }
    Ok(())
}
