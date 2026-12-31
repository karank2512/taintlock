//! `taintlock.provenance.v1`: what was read, how it was classified and which policy entry
//! decided it. Everything here goes inside audit `details`; the audit record schema is
//! unchanged. Classification uses protocol metadata only, never the content of a response.

use serde_json::{json, Value};

use crate::config::{McpResourceRule, McpServerConfig, TaintSourceClass};
use crate::error::Result;
use crate::taint::mint_random_hex_token;

pub const PROVENANCE_SCHEMA: &str = "taintlock.provenance.v1";
/// Event recorded once per observed read, for trusted and untrusted sources alike.
pub const SOURCE_READ_EVENT: &str = "source_read_observed";
/// Event recorded after bytes were handed to the client. It says nothing about whether a
/// model used or understood them.
pub const SOURCE_SUPPLIED_EVENT: &str = "source_supplied_to_client";
/// Channel of records made from a vendor hook event.
pub const HOOK_CHANNEL: &str = "vendor_hook";
/// The tool was about to run. It may still have been denied, failed or read nothing, so this
/// never shows that bytes were read or reached a client or a model.
pub const READ_INTENT_STAGE: &str = "read_intent";
/// How a `read_intent` record is described to a reader.
pub const READ_INTENT_LABEL: &str = "attempted read via vendor hook";
/// Every read-capable tool is untrusted before it runs, whatever it is about to read.
pub const PRETOOL_BASIS: &str = "conservative_pretool";
/// A completion arrived for a call that no hook announced.
pub const ORPHAN_BASIS: &str = "orphan_completion";
/// Basis of the mark for a vendor session that continues one this supervisor never saw.
pub const RESUMED_BASIS: &str = "resumed_context";
/// Key in a `tools/call` result's `_meta` object naming the origin URI of the returned data.
pub const ORIGIN_META_KEY: &str = "taintlock_origin";

const MAX_ORIGIN_BYTES: usize = 2048;

/// Mint a reference that links records without revealing anything about their subject.
pub fn new_ref(prefix: &str) -> Result<String> {
    Ok(format!("{}_{}", prefix, mint_random_hex_token(8)?.as_str()))
}

/// How one read was classified, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classification {
    pub source: TaintSourceClass,
    pub basis: &'static str,
    pub policy_rule: String,
    /// `matched`, `missing`, `invalid` or `unmatched`; `None` when no resource rule applies.
    pub origin_status: Option<&'static str>,
    /// Origin of the matching rule. Written by the policy author, so safe to log; an origin
    /// that matched nothing is not repeated.
    pub rule_origin: Option<String>,
}

impl Classification {
    pub fn is_untrusted(&self) -> bool {
        self.source == TaintSourceClass::Untrusted
    }
}

/// Classify a `tools/call` response. Without a resource rule for the tool this is the tool
/// policy or server default, exactly as before resource rules existed.
pub fn classify_tool_read(
    server: &McpServerConfig,
    tool: &str,
    response: &Value,
) -> Classification {
    let rules = covering(server, |rule| rule.tools.iter().any(|name| name == tool));
    if rules.is_empty() {
        return match server.tools.get(tool) {
            Some(policy) => Classification {
                source: policy.source,
                basis: "tool_policy",
                policy_rule: format!("mcp_servers.{}.tools.{}", server.name, tool),
                origin_status: None,
                rule_origin: None,
            },
            None => server_default(server),
        };
    }

    let mut origins = vec![attested_origin(response).unwrap_or(&Value::Null)];
    // An embedded resource names its own origin. It can only lower trust, never raise it.
    // Content that is not a list of objects could hold one that is not seen here.
    match response.pointer("/result/content") {
        None => {}
        Some(Value::Array(items)) if items.iter().all(Value::is_object) => origins.extend(
            items
                .iter()
                .filter_map(|item| item.get("resource"))
                .map(|resource| resource.get("uri").unwrap_or(&Value::Null)),
        ),
        Some(_) => return unresolved(server, "invalid"),
    }
    classify_origins(server, &rules, &origins)
}

/// Classify a `resources/read` response. When a resource rule covers the method, the requested
/// URI and the URI of every returned item must all match trusted rules to be trusted.
pub fn classify_resource_read(
    server: &McpServerConfig,
    requested_uri: &Value,
    response: &Value,
) -> Classification {
    let rules = covering(server, |rule| rule.resources_read);
    if rules.is_empty() {
        return server_default(server);
    }

    let mut origins = vec![requested_uri];
    match response
        .pointer("/result/contents")
        .and_then(Value::as_array)
    {
        Some(items) if !items.is_empty() => origins.extend(
            items
                .iter()
                .map(|item| item.get("uri").unwrap_or(&Value::Null)),
        ),
        _ => origins.push(&Value::Null),
    }
    origins.extend(attested_origin(response));
    classify_origins(server, &rules, &origins)
}

fn covering(
    server: &McpServerConfig,
    covers: impl Fn(&McpResourceRule) -> bool,
) -> Vec<&McpResourceRule> {
    server.resource_rules.iter().filter(|r| covers(r)).collect()
}

fn attested_origin(response: &Value) -> Option<&Value> {
    response.get("result")?.get("_meta")?.get(ORIGIN_META_KEY)
}

fn server_default(server: &McpServerConfig) -> Classification {
    Classification {
        source: server.default_source,
        basis: "server_default",
        policy_rule: format!("mcp_servers.{}.default_source", server.name),
        origin_status: None,
        rule_origin: None,
    }
}

/// One unresolved origin makes the whole read untrusted; otherwise one untrusted origin does.
fn classify_origins(
    server: &McpServerConfig,
    rules: &[&McpResourceRule],
    origins: &[&Value],
) -> Classification {
    let mut chosen: Option<&McpResourceRule> = None;
    for origin in origins {
        match resolve_origin(rules, origin) {
            Ok(rule) => {
                let lowers = rule.source == TaintSourceClass::Untrusted
                    && chosen.is_some_and(|c| c.source == TaintSourceClass::Trusted);
                if chosen.is_none() || lowers {
                    chosen = Some(rule);
                }
            }
            Err(status) => return unresolved(server, status),
        }
    }
    match chosen {
        Some(rule) => Classification {
            source: rule.source,
            basis: "resource_rule",
            policy_rule: format!("mcp_servers.{}.resource_rules.{}", server.name, rule.id),
            origin_status: Some("matched"),
            rule_origin: Some(rule.origin.clone()),
        },
        None => unresolved(server, "missing"),
    }
}

fn unresolved(server: &McpServerConfig, status: &'static str) -> Classification {
    Classification {
        source: TaintSourceClass::Untrusted,
        basis: "missing_metadata_default",
        policy_rule: format!("mcp_servers.{}.resource_rules", server.name),
        origin_status: Some(status),
        rule_origin: None,
    }
}

fn resolve_origin<'a>(
    rules: &[&'a McpResourceRule],
    origin: &Value,
) -> std::result::Result<&'a McpResourceRule, &'static str> {
    let uri = match origin {
        Value::Null => return Err("missing"),
        Value::String(uri) if is_canonical_origin(uri) => uri,
        _ => return Err("invalid"),
    };
    rules
        .iter()
        .filter(|rule| {
            uri == &rule.origin || (rule.origin.ends_with('/') && uri.starts_with(&rule.origin))
        })
        .max_by_key(|rule| rule.origin.len())
        .copied()
        .ok_or("unmatched")
}

/// Accept only absolute URIs with a single spelling, so prefix matching cannot be sidestepped
/// with dot segments, encoded characters, credentials, queries or letter case in the host.
pub fn is_canonical_origin(uri: &str) -> bool {
    if uri.len() > MAX_ORIGIN_BYTES
        || !uri.bytes().all(|b| (0x21..=0x7e).contains(&b))
        || uri.contains(['*', '?', '#', '\\'])
        || !has_canonical_escapes(uri.as_bytes())
    {
        return false;
    }
    let Some((scheme, rest)) = uri.split_once("://") else {
        return false;
    };
    let Some((authority, path)) = rest.split_once('/') else {
        return false;
    };
    let scheme_ok = scheme.starts_with(|c: char| c.is_ascii_lowercase())
        && scheme
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+-.".contains(&b));
    let authority_ok = !authority.contains(['@', '%'])
        && !authority.bytes().any(|b| b.is_ascii_uppercase())
        && (!authority.is_empty() || scheme == "file");
    let segments: Vec<&str> = path.split('/').collect();
    let path_ok = segments.iter().enumerate().all(|(i, segment)| {
        !matches!(*segment, "." | "..") && (!segment.is_empty() || i + 1 == segments.len())
    });
    scheme_ok && authority_ok && path_ok
}

/// Escapes must be uppercase hex, and only a byte that cannot be written plainly may be escaped:
/// a space, one of `*`, `?` and `#`, or a byte outside ASCII. An escape never stands for a control
/// byte or for a character that would change how the path splits.
fn has_canonical_escapes(bytes: &[u8]) -> bool {
    let hex = |b: Option<&u8>| match b {
        Some(b @ b'0'..=b'9') => Some(b - b'0'),
        Some(b @ b'A'..=b'F') => Some(b - b'A' + 10),
        _ => None,
    };
    bytes
        .iter()
        .enumerate()
        .filter(|(_, b)| **b == b'%')
        .all(
            |(i, _)| match (hex(bytes.get(i + 1)), hex(bytes.get(i + 2))) {
                (Some(high), Some(low)) => {
                    let decoded = high * 16 + low;
                    !decoded.is_ascii() || b" *?#".contains(&decoded)
                }
                _ => false,
            },
        )
}

/// Details for an MCP `source_read_observed` record.
pub struct McpRead<'a> {
    pub event_ref: &'a str,
    pub server: &'a str,
    /// `tools/call` or `resources/read`.
    pub method: &'a str,
    /// Tool name for `tools/call`; `None` for `resources/read`.
    pub tool: Option<&'a str>,
    /// The string passed to the taint ledger when the read is untrusted.
    pub source: &'a str,
    pub classification: &'a Classification,
    pub response: &'a Value,
    pub raised_state: bool,
    pub policy_sha256: &'a str,
}

impl McpRead<'_> {
    pub fn details(&self) -> Value {
        let c = self.classification;
        let response_kind = if self.response.get("error").is_some() {
            "protocol_error"
        } else if self.response.pointer("/result/isError") == Some(&Value::Bool(true)) {
            "tool_error"
        } else {
            "result"
        };
        json!({
            "schema": PROVENANCE_SCHEMA,
            "event_ref": self.event_ref,
            "stage": "response_observed",
            "channel": if self.tool.is_some() { "mcp_tool" } else { "mcp_resource" },
            "server": self.server,
            "method": self.method,
            "tool_or_method": self.tool.unwrap_or(self.method),
            "source": self.source,
            "source_identity": c.rule_origin.as_deref().unwrap_or(self.source),
            "classification": c.source,
            "basis": c.basis,
            "policy_rule": c.policy_rule,
            "origin_status": c.origin_status,
            "response_kind": response_kind,
            "raised_state": self.raised_state,
            "policy_sha256": self.policy_sha256,
        })
    }
}

#[cfg(test)]
mod origin_tests {
    use super::*;

    #[test]
    fn only_single_spelling_absolute_uris_are_accepted() {
        for good in [
            "fixture://handbook/",
            "fixture://handbook/a/b.md",
            "fixture://handbook/a%20b",
            "file:///srv/fixture/",
            "https://docs.example.test/@team/page",
        ] {
            assert!(is_canonical_origin(good), "{good}");
        }
        for bad in [
            "",
            "handbook",
            "fixture:handbook",
            "fixture://handbook",
            "fixture:///handbook/",
            "Fixture://handbook/",
            "fixture://Handbook/",
            "fixture://user@handbook/",
            "fixture://handbook/../public/",
            "fixture://handbook/./a",
            "fixture://handbook//a",
            "fixture://handbook/%2e%2e/public",
            "fixture://handbook/%2E%2E/public",
            "fixture://handbook/%70ublic",
            "fixture://handbook/a%2Fb",
            "fixture://handbook/a%c3",
            "fixture://handbook/a%2",
            "fixture://handbook/a?b",
            "fixture://handbook/a#b",
            "fixture://handbook/a\\b",
            "fixture://handbook/*",
            "fixture://handbook/a b",
        ] {
            assert!(!is_canonical_origin(bad), "{bad}");
        }
    }

    #[test]
    fn no_byte_has_two_accepted_spellings() {
        let accepted = |text: &str| is_canonical_origin(&format!("fixture://handbook/a{text}b"));
        let mut plain_only = String::new();
        for byte in 0..=u8::MAX {
            let plain = accepted(&char::from(byte).to_string());
            let (upper, lower) = (format!("%{byte:02X}"), format!("%{byte:02x}"));
            let escaped = accepted(&upper);
            assert!(lower == upper || !accepted(&lower), "{byte:#x}");
            assert!(!(plain && escaped), "{byte:#x}");

            let can_be_plain = byte.is_ascii_graphic() && !b"*?#\\%".contains(&byte);
            assert_eq!(plain, can_be_plain, "{byte:#x}");
            // These bytes have no meaning of their own in a path, so one spelling must be accepted.
            let is_ordinary = !(byte.is_ascii_alphanumeric()
                || byte.is_ascii_control()
                || b"-._~/\\%".contains(&byte));
            assert_eq!(escaped, is_ordinary && !can_be_plain, "{byte:#x}");
            if is_ordinary && can_be_plain {
                plain_only.push(char::from(byte));
            }
        }
        assert_eq!(plain_only, "!\"$&'()+,:;<=>@[]^`{|}");
        assert_eq!(plain_only.len(), 22);
    }
}
