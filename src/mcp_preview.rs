use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::lockfile::{canonical_json_string, sha256_hex};
use crate::scrubber::ScrubRuleSet;

/// Non-destination argument values longer than this (in UTF-8 bytes) are collapsed
/// into a start/end preview with an explicit `N bytes NOT SHOWN` notice.
pub const PREVIEW_COLLAPSE_THRESHOLD: usize = 320;
const PREVIEW_HEAD_BYTES: usize = 128;
const PREVIEW_TAIL_BYTES: usize = 128;

const REDACTED_SECRET_SHAPED: &str = "[REDACTED:secret-shaped]";
const REDACTED_PREFIX: &str = "[REDACTED:";

/// Return true if `c` must be rendered as a Unicode escape sequence in terminal prompts
/// so argument text cannot inject newlines, terminal escapes, or bidi direction overrides.
pub(crate) fn is_approval_escaped_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// Escape control, newline, and direction-override characters without a length cutoff.
pub fn escape_approval_text(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    for c in source.chars() {
        if is_approval_escaped_char(c) {
            out.push_str(&c.escape_unicode().to_string());
        } else {
            out.push(c);
        }
    }
    out
}

/// Destination argument names whose values are always shown in full (never collapsed).
pub fn is_destination_arg(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "repo" | "url" | "to" | "channel" | "path"
    )
}

fn is_secret_key(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "password"
            | "passwd"
            | "pwd"
            | "secret"
            | "token"
            | "api_key"
            | "apikey"
            | "access_token"
            | "refresh_token"
            | "auth_token"
            | "private_key"
            | "secret_key"
            | "client_secret"
            | "webhook_secret"
            | "signing_key"
            | "encryption_key"
            | "authorization"
            | "bearer"
            | "credential"
            | "credentials"
            | "cookie"
            | "session_token"
            | "aws_secret_access_key"
    ) || lower.ends_with("_secret")
        || lower.ends_with("_token")
        || lower.ends_with("_password")
        || lower.ends_with("_passwd")
        || lower.ends_with("_api_key")
        || lower.ends_with("_apikey")
        || lower.ends_with("_private_key")
        || lower.ends_with("_credential")
}

/// Canonical payload digest for an MCP `tools/call` sink check.
///
/// When `extra_params_json` is `None`, this hashes `args_json` directly (matching the
/// existing canonical arguments digest). When extra `params` keys besides `name` and
/// `arguments` are present, both canonical JSON strings are bound together separated by
/// a newline (which cannot appear unescaped inside compact canonical JSON).
pub fn mcp_payload_sha256(args_json: &str, extra_params_json: Option<&str>) -> String {
    match extra_params_json {
        None => sha256_hex(args_json.as_bytes()),
        Some(extra) => {
            let mut combined = String::with_capacity(args_json.len() + 1 + extra.len());
            combined.push_str(args_json);
            combined.push('\n');
            combined.push_str(extra);
            sha256_hex(combined.as_bytes())
        }
    }
}

/// Canonical verified MCP arguments plus any non-standard `params` fields.
pub type VerifiedMcpPayload = (Value, Option<Map<String, Value>>);

/// Verify that the raw MCP payload strings sent for preview are valid canonical JSON
/// and match `expected_sha256`.
pub fn verify_mcp_payload_digest(
    expected_sha256: &str,
    args_json: &str,
    extra_params_json: Option<&str>,
) -> std::result::Result<VerifiedMcpPayload, &'static str> {
    let args_val: Value =
        serde_json::from_str(args_json).map_err(|_| "MCP arguments are not valid JSON")?;
    let canonical_args =
        canonical_json_string(&args_val).map_err(|_| "MCP arguments could not be canonicalized")?;
    if canonical_args != args_json {
        return Err("MCP arguments are not canonical JSON");
    }

    let extra_map = match extra_params_json {
        None => None,
        Some(extra_str) => {
            let extra_val: Value = serde_json::from_str(extra_str)
                .map_err(|_| "MCP extra params are not valid JSON")?;
            let canonical_extra = canonical_json_string(&extra_val)
                .map_err(|_| "MCP extra params could not be canonicalized")?;
            if canonical_extra != extra_str {
                return Err("MCP extra params are not canonical JSON");
            }
            let Value::Object(map) = extra_val else {
                return Err("MCP extra params must be a JSON object");
            };
            if map.is_empty() || map.contains_key("name") || map.contains_key("arguments") {
                return Err("MCP extra params contain invalid keys");
            }
            Some(map)
        }
    };

    let computed = mcp_payload_sha256(args_json, extra_params_json);
    if computed != expected_sha256 {
        return Err("MCP arguments digest mismatch; failing closed");
    }
    Ok((args_val, extra_map))
}

#[derive(Clone)]
struct PreviewArg {
    name: String,
    is_destination: bool,
    masked_value: Zeroizing<String>,
}

/// Ephemeral, in-memory preview of an MCP write call for terminal approval prompts.
/// Never serialized into audit logs or pending records.
#[derive(Clone)]
pub struct ApprovalPreview {
    non_object: bool,
    arg_names: Vec<String>,
    args: Vec<PreviewArg>,
    vaulted_secrets: Vec<String>,
    secret_shaped_matches: usize,
}

impl fmt::Debug for ApprovalPreview {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovalPreview")
            .field("non_object", &self.non_object)
            .field("arg_count", &self.args.len())
            .field("vaulted_secret_count", &self.vaulted_secrets.len())
            .field("secret_shaped_matches", &self.secret_shaped_matches)
            .finish()
    }
}

struct MaskTracker<'a> {
    scrubber: Option<&'a Arc<ScrubRuleSet>>,
    vaulted: BTreeSet<String>,
    secret_shaped: usize,
}

impl<'a> MaskTracker<'a> {
    fn new(scrubber: Option<&'a Arc<ScrubRuleSet>>) -> Self {
        Self {
            scrubber,
            vaulted: BTreeSet::new(),
            secret_shaped: 0,
        }
    }

    fn mask_text(&mut self, raw: &str) -> String {
        let mut vault_hits = BTreeSet::new();
        let after_vault = if let Some(scrubber) = self.scrubber {
            let (scrubbed, hits) = scrubber.scrub_str(raw);
            for hit in hits {
                vault_hits.insert(hit.clone());
                self.vaulted.insert(hit);
            }
            scrubbed
        } else {
            raw.to_string()
        };
        let (masked, shaped_count) = mask_secret_shaped(&after_vault, &vault_hits);
        self.secret_shaped += shaped_count;
        masked
    }

    fn mask_json_value(&mut self, val: &Value) -> Value {
        match val {
            Value::String(s) => Value::String(self.mask_text(s)),
            Value::Array(items) => {
                Value::Array(items.iter().map(|v| self.mask_json_value(v)).collect())
            }
            Value::Object(map) => {
                let mut out = Map::with_capacity(map.len());
                for (k, v) in map {
                    let masked_val = if is_secret_key(k) {
                        self.mask_secret_field_value(v)
                    } else {
                        self.mask_json_value(v)
                    };
                    out.insert(k.clone(), masked_val);
                }
                Value::Object(out)
            }
            other => other.clone(),
        }
    }

    fn mask_secret_field_value(&mut self, val: &Value) -> Value {
        match val {
            Value::String(s) => {
                let mut vault_hits = BTreeSet::new();
                let after_vault = if let Some(scrubber) = self.scrubber {
                    let (scrubbed, hits) = scrubber.scrub_str(s);
                    for hit in hits {
                        vault_hits.insert(hit.clone());
                        self.vaulted.insert(hit);
                    }
                    scrubbed
                } else {
                    s.clone()
                };
                if after_vault.len() >= 4 && !is_exact_vault_marker(&after_vault, &vault_hits) {
                    self.secret_shaped += 1;
                    Value::String(REDACTED_SECRET_SHAPED.to_string())
                } else {
                    Value::String(after_vault)
                }
            }
            other => self.mask_json_value(other),
        }
    }

    fn format_arg_value(&mut self, key: &str, val: &Value) -> Zeroizing<String> {
        let masked_val = if is_secret_key(key) {
            self.mask_secret_field_value(val)
        } else {
            self.mask_json_value(val)
        };
        let text = match masked_val {
            Value::String(s) => s,
            other => {
                let serialized =
                    canonical_json_string(&other).unwrap_or_else(|_| other.to_string());
                // Also run the scrubber on serialized JSON in case a vaulted secret was split
                // or appeared across JSON punctuation.
                self.mask_text(&serialized)
            }
        };
        Zeroizing::new(text)
    }
}

impl ApprovalPreview {
    /// Build a masked preview from verified canonical MCP payload values.
    pub fn from_verified_values(
        args_val: &Value,
        extra_params: Option<&Map<String, Value>>,
        scrubber: Option<&Arc<ScrubRuleSet>>,
    ) -> Self {
        let mut tracker = MaskTracker::new(scrubber);
        let mut non_object = false;
        let mut arg_names = Vec::new();
        let mut dest_args = Vec::new();
        let mut other_args = Vec::new();

        match args_val {
            Value::Object(map) => {
                let sorted: BTreeMap<&String, &Value> = map.iter().collect();
                for (k, v) in sorted {
                    arg_names.push(k.clone());
                    let is_destination = is_destination_arg(k);
                    let masked_value = tracker.format_arg_value(k, v);
                    let entry = PreviewArg {
                        name: k.clone(),
                        is_destination,
                        masked_value,
                    };
                    if is_destination {
                        dest_args.push(entry);
                    } else {
                        other_args.push(entry);
                    }
                }
            }
            Value::Null => {}
            other => {
                non_object = true;
                let masked_value = tracker.format_arg_value("arguments", other);
                other_args.push(PreviewArg {
                    name: "arguments".to_string(),
                    is_destination: false,
                    masked_value,
                });
            }
        }

        if let Some(extra) = extra_params {
            let sorted: BTreeMap<&String, &Value> = extra.iter().collect();
            for (k, v) in sorted {
                let display_key = format!("params.{k}");
                arg_names.push(display_key.clone());
                let masked_value = tracker.format_arg_value(k, v);
                other_args.push(PreviewArg {
                    name: display_key,
                    is_destination: false,
                    masked_value,
                });
            }
        }

        dest_args.extend(other_args);
        Self {
            non_object,
            arg_names,
            args: dest_args,
            vaulted_secrets: tracker.vaulted.into_iter().collect(),
            secret_shaped_matches: tracker.secret_shaped,
        }
    }

    /// Build a masked preview from canonical MCP JSON strings (convenience for tests).
    pub fn from_mcp_json(
        args_json: &str,
        extra_params_json: Option<&str>,
        scrubber: Option<&Arc<ScrubRuleSet>>,
    ) -> std::result::Result<Self, &'static str> {
        let args_val: Value =
            serde_json::from_str(args_json).map_err(|_| "MCP arguments are not valid JSON")?;
        let extra_map = match extra_params_json {
            None => None,
            Some(s) => match serde_json::from_str::<Value>(s) {
                Ok(Value::Object(m)) => Some(m),
                _ => return Err("MCP extra params must be a JSON object"),
            },
        };
        Ok(Self::from_verified_values(
            &args_val,
            extra_map.as_ref(),
            scrubber,
        ))
    }

    /// Return true if any secret (vaulted or secret-shaped) was detected and masked.
    pub fn has_secret_warning(&self) -> bool {
        !self.vaulted_secrets.is_empty() || self.secret_shaped_matches > 0
    }

    /// Return true if any argument value is collapsed in the initial summary.
    pub fn has_hidden_values(&self) -> bool {
        self.args.iter().any(|arg| collapse_plan(arg).is_some())
    }

    /// Render the MCP arguments section for the terminal approval prompt.
    pub fn render_summary(&self) -> String {
        let mut out = String::new();

        if self.has_secret_warning() {
            out.push_str("secret_warning: WARNING: ");
            match (!self.vaulted_secrets.is_empty(), self.secret_shaped_matches) {
                (true, 0) => {
                    let names: Vec<String> = self
                        .vaulted_secrets
                        .iter()
                        .map(|n| escape_approval_text(n))
                        .collect();
                    out.push_str(&format!(
                        "vaulted secret detected and masked in arguments ({})\n",
                        names.join(", ")
                    ));
                }
                (false, n) => {
                    let noun = if n == 1 { "match" } else { "matches" };
                    out.push_str(&format!(
                        "secret-shaped string detected and masked in arguments ({n} {noun})\n"
                    ));
                }
                (true, n) => {
                    let names: Vec<String> = self
                        .vaulted_secrets
                        .iter()
                        .map(|s| escape_approval_text(s))
                        .collect();
                    let noun = if n == 1 { "match" } else { "matches" };
                    out.push_str(&format!(
                        "secret detected and masked in arguments (vaulted: {}; secret-shaped: {n} {noun})\n",
                        names.join(", ")
                    ));
                }
            }
        }

        if self.non_object {
            out.push_str("arg_names:     (non-object JSON)\n");
        } else if self.arg_names.is_empty() {
            out.push_str("arg_names:     (none)\n");
        } else {
            let escaped_names: Vec<String> = self
                .arg_names
                .iter()
                .map(|n| escape_approval_text(n))
                .collect();
            out.push_str(&format!("arg_names:     {}\n", escaped_names.join(", ")));
        }

        if self.args.is_empty() {
            out.push_str("arguments:     (none)\n");
            return out;
        }

        out.push_str("arguments:\n");
        for arg in &self.args {
            let disp_name = escape_approval_text(&arg.name);
            let total_bytes = arg.masked_value.len();
            if arg.is_destination {
                out.push_str(&format!(
                    "  {} (destination, {} bytes): {}\n",
                    disp_name,
                    total_bytes,
                    escape_approval_text(&arg.masked_value)
                ));
            } else if let Some((head_end, tail_start)) = collapse_plan(arg) {
                let hidden_bytes = tail_start - head_end;
                let head = escape_approval_text(&arg.masked_value[..head_end]);
                let tail = escape_approval_text(&arg.masked_value[tail_start..]);
                out.push_str(&format!(
                    "  {} ({} bytes):\n    start: {}\n    ... {} bytes NOT SHOWN (total {} bytes; enter 'v' or 'v {}' to view full) ...\n    end:   {}\n",
                    disp_name,
                    total_bytes,
                    head,
                    hidden_bytes,
                    total_bytes,
                    disp_name,
                    tail
                ));
            } else {
                out.push_str(&format!(
                    "  {} ({} bytes): {}\n",
                    disp_name,
                    total_bytes,
                    escape_approval_text(&arg.masked_value)
                ));
            }
        }
        out
    }

    /// Render full masked & escaped values when the operator enters `[v]iew` or `v <arg>`.
    pub fn render_full(&self, requested: Option<&str>) -> String {
        let mut out = String::new();
        if let Some(target) = requested {
            let found = self
                .args
                .iter()
                .find(|a| a.name == target || escape_approval_text(&a.name) == target);
            match found {
                Some(arg) => append_full_arg(&mut out, arg),
                None => out.push_str(&format!(
                    "No argument named '{}'.\n",
                    escape_approval_text(target)
                )),
            }
            return out;
        }

        let hidden: Vec<&PreviewArg> = self
            .args
            .iter()
            .filter(|a| collapse_plan(a).is_some())
            .collect();
        let to_show: Vec<&PreviewArg> = if hidden.is_empty() {
            self.args.iter().collect()
        } else {
            hidden
        };
        if to_show.is_empty() {
            out.push_str("No arguments to display.\n");
            return out;
        }
        for arg in to_show {
            append_full_arg(&mut out, arg);
        }
        out
    }
}

fn append_full_arg(out: &mut String, arg: &PreviewArg) {
    let disp_name = escape_approval_text(&arg.name);
    let total_bytes = arg.masked_value.len();
    out.push_str(&format!(
        "--- BEGIN FULL VALUE: {} ({} bytes) ---\n{}\n--- END FULL VALUE: {} ---\n",
        disp_name,
        total_bytes,
        escape_approval_text(&arg.masked_value),
        disp_name
    ));
}

fn collapse_plan(arg: &PreviewArg) -> Option<(usize, usize)> {
    if arg.is_destination {
        return None;
    }
    let s = arg.masked_value.as_str();
    if s.len() <= PREVIEW_COLLAPSE_THRESHOLD {
        return None;
    }
    let mut head_end = floor_char_boundary(s, PREVIEW_HEAD_BYTES);
    let mut tail_start = ceil_char_boundary(s, s.len().saturating_sub(PREVIEW_TAIL_BYTES));

    // Keep `[REDACTED:...]` tags whole if a slice boundary falls inside one.
    head_end = avoid_splitting_redacted_end(s, head_end);
    tail_start = avoid_splitting_redacted_start(s, tail_start);

    if head_end < tail_start {
        Some((head_end, tail_start))
    } else {
        None
    }
}

fn floor_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

fn redacted_span_containing(s: &str, pos: usize) -> Option<(usize, usize)> {
    let mut search = 0usize;
    while let Some(rel) = s[search..].find(REDACTED_PREFIX) {
        let start = search + rel;
        if let Some(close_rel) = s[start..].find(']') {
            let end = start + close_rel + 1;
            if pos > start && pos < end {
                return Some((start, end));
            }
            search = end;
        } else {
            break;
        }
    }
    None
}

fn avoid_splitting_redacted_end(s: &str, head_end: usize) -> usize {
    match redacted_span_containing(s, head_end) {
        Some((_, end)) => end,
        None => head_end,
    }
}

fn avoid_splitting_redacted_start(s: &str, tail_start: usize) -> usize {
    match redacted_span_containing(s, tail_start) {
        Some((start, _)) => start,
        None => tail_start,
    }
}

fn is_exact_vault_marker(s: &str, vault_hits: &BTreeSet<String>) -> bool {
    let Some(inner) = s
        .strip_prefix(REDACTED_PREFIX)
        .and_then(|rest| rest.strip_suffix(']'))
    else {
        return false;
    };
    vault_hits.contains(inner)
}

fn match_vault_marker(rest: &str, vault_hits: &BTreeSet<String>) -> Option<usize> {
    if vault_hits.is_empty() || !rest.starts_with(REDACTED_PREFIX) {
        return None;
    }
    let close = rest.find(']')?;
    let inner = &rest[REDACTED_PREFIX.len()..close];
    if vault_hits.contains(inner) {
        Some(close + 1)
    } else {
        None
    }
}

/// Scan `input` for secret-shaped strings (provider tokens, private keys, JWTs,
/// Bearer/Basic credentials, URL embedded credentials, inline secret assignments,
/// and high-entropy standalone tokens) and replace each with `[REDACTED:secret-shaped]`.
pub(crate) fn mask_secret_shaped(input: &str, vault_hits: &BTreeSet<String>) -> (String, usize) {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut pos = 0usize;
    let mut count = 0usize;

    while pos < len {
        // 0. Preserve genuine `[REDACTED:<NAME>]` markers emitted by the vault scrubber.
        if let Some(marker_len) = match_vault_marker(&input[pos..], vault_hits) {
            let end = pos + marker_len;
            out.push_str(&input[pos..end]);
            pos = end;
            continue;
        }

        // 1. PEM private key block (`-----BEGIN ... PRIVATE KEY-----` ... `-----END ...`).
        if let Some(end) = match_pem_private_key(input, pos) {
            out.push_str(REDACTED_SECRET_SHAPED);
            count += 1;
            pos = end;
            continue;
        }

        // 2. URL embedded credentials (`scheme://userinfo@host`).
        if let Some((keep_end, mask_end)) = match_url_credentials(input, pos, vault_hits) {
            out.push_str(&input[pos..keep_end]);
            out.push_str(REDACTED_SECRET_SHAPED);
            count += 1;
            pos = mask_end;
            continue;
        }

        // 3. `Bearer <token>` / `Basic <token>` header-style credentials.
        if is_word_start(bytes, pos) {
            if let Some((keep_end, mask_end)) = match_auth_scheme(input, pos, vault_hits) {
                out.push_str(&input[pos..keep_end]);
                out.push_str(REDACTED_SECRET_SHAPED);
                count += 1;
                pos = mask_end;
                continue;
            }

            // 4. Inline secret assignment (`password=...`, `api_key: ...`, etc.).
            if let Some((keep_end, mask_end)) =
                match_inline_secret_assignment(input, pos, vault_hits)
            {
                out.push_str(&input[pos..keep_end]);
                out.push_str(REDACTED_SECRET_SHAPED);
                count += 1;
                pos = mask_end;
                continue;
            }

            // 5. Known provider token prefixes & TaintLock vault handles.
            if let Some(end) = match_prefixed_token(input, pos) {
                out.push_str(REDACTED_SECRET_SHAPED);
                count += 1;
                pos = end;
                continue;
            }

            // 6. JWT (`eyJ... . eyJ... . ...`).
            if let Some(end) = match_jwt(input, pos) {
                out.push_str(REDACTED_SECRET_SHAPED);
                count += 1;
                pos = end;
                continue;
            }

            // 7. High-entropy standalone token (>=32 chars, upper+lower+digit, entropy>=4.0).
            if let Some(end) = match_high_entropy_token(input, pos) {
                out.push_str(REDACTED_SECRET_SHAPED);
                count += 1;
                pos = end;
                continue;
            }
        }

        let ch = input[pos..].chars().next().unwrap();
        out.push(ch);
        pos += ch.len_utf8();
    }

    (out, count)
}

fn is_word_start(bytes: &[u8], pos: usize) -> bool {
    if pos == 0 {
        return true;
    }
    let prev = bytes[pos - 1];
    !(prev.is_ascii_alphanumeric() || prev == b'_')
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn is_b64_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+' | b'/' | b'=' | b'.')
}

fn match_pem_private_key(input: &str, pos: usize) -> Option<usize> {
    let rest = &input[pos..];
    if !rest.starts_with("-----BEGIN ") {
        return None;
    }
    let header_end = rest.find("-----")?;
    let after_begin = &rest[header_end + 5..];
    let close_hdr = after_begin.find("-----")?;
    let label = &after_begin[..close_hdr];
    if !label.contains("PRIVATE KEY")
        || !label
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ')
    {
        return None;
    }
    let body = label.strip_prefix("BEGIN ")?;
    let end_marker = format!("-----END {body}-----");
    if let Some(end_rel) = rest.find(&end_marker) {
        Some(pos + end_rel + end_marker.len())
    } else {
        Some(input.len())
    }
}

fn match_url_credentials(
    input: &str,
    pos: usize,
    vault_hits: &BTreeSet<String>,
) -> Option<(usize, usize)> {
    let bytes = input.as_bytes();
    if pos > 0 && (bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_') {
        return None;
    }
    if !bytes[pos].is_ascii_alphabetic() {
        return None;
    }
    let mut i = pos + 1;
    while i < bytes.len()
        && i - pos < 16
        && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'+' | b'-' | b'.'))
    {
        i += 1;
    }
    if !bytes[i..].starts_with(b"://") {
        return None;
    }
    let after_scheme = i + 3;
    let mut j = after_scheme;
    let mut at_pos = None;
    while j < bytes.len() {
        let b = bytes[j];
        if b == b'@' {
            at_pos = Some(j);
            break;
        }
        if b.is_ascii_whitespace() || matches!(b, b'/' | b'?' | b'#' | b'"' | b'\'' | b'<' | b'>') {
            return None;
        }
        j += 1;
    }
    let at = at_pos?;
    let userinfo = &input[after_scheme..at];
    if userinfo.is_empty() || match_vault_marker(userinfo, vault_hits).is_some() {
        return None;
    }
    if let Some((_, pass)) = userinfo.split_once(':') {
        if is_exact_vault_marker(pass, vault_hits) {
            return None;
        }
    }
    if userinfo.contains(':') || userinfo.len() >= 12 {
        Some((after_scheme, at))
    } else {
        None
    }
}

fn match_auth_scheme(
    input: &str,
    pos: usize,
    vault_hits: &BTreeSet<String>,
) -> Option<(usize, usize)> {
    let bytes = input.as_bytes();
    let rest_bytes = &bytes[pos..];
    let scheme_len = if rest_bytes.len() >= 7 && rest_bytes[..7].eq_ignore_ascii_case(b"bearer ") {
        7
    } else if rest_bytes.len() >= 6 && rest_bytes[..6].eq_ignore_ascii_case(b"basic ") {
        6
    } else {
        return None;
    };
    let mut start = pos + scheme_len;
    while start < bytes.len() && bytes[start] == b' ' {
        start += 1;
    }
    if match_vault_marker(&input[start..], vault_hits).is_some() {
        return None;
    }
    let mut end = start;
    while end < bytes.len() && (is_b64_token_char(bytes[end]) || bytes[end] == b'~') {
        end += 1;
    }
    if end - start >= 16 {
        Some((start, end))
    } else {
        None
    }
}

fn match_inline_secret_assignment(
    input: &str,
    pos: usize,
    vault_hits: &BTreeSet<String>,
) -> Option<(usize, usize)> {
    const KEYS: &[&[u8]] = &[
        b"aws_secret_access_key",
        b"client_secret",
        b"access_token",
        b"refresh_token",
        b"private_key",
        b"secret_key",
        b"auth_token",
        b"password",
        b"api_key",
        b"apikey",
        b"passwd",
        b"secret",
        b"token",
    ];
    let bytes = input.as_bytes();
    let rest_bytes = &bytes[pos..];
    let matched_key = KEYS.iter().find(|k| {
        rest_bytes.len() > k.len()
            && rest_bytes[..k.len()].eq_ignore_ascii_case(k)
            && !rest_bytes[k.len()].is_ascii_alphanumeric()
            && rest_bytes[k.len()] != b'_'
    })?;

    let mut i = pos + matched_key.len();
    while i < bytes.len() && bytes[i] == b' ' {
        i += 1;
    }
    if i >= bytes.len() || !matches!(bytes[i], b'=' | b':') {
        return None;
    }
    i += 1;
    while i < bytes.len() && bytes[i] == b' ' {
        i += 1;
    }
    let quote = if i < bytes.len() && matches!(bytes[i], b'"' | b'\'') {
        let q = bytes[i];
        i += 1;
        Some(q)
    } else {
        None
    };
    let val_start = i;
    if match_vault_marker(&input[val_start..], vault_hits).is_some() {
        return None;
    }
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                break;
            }
        }
        if b.is_ascii_whitespace() || matches!(b, b',' | b';' | b'}' | b']' | b')' | b'"' | b'\'') {
            break;
        }
        i += 1;
    }
    let val_len = i - val_start;
    if val_len >= 12 {
        Some((val_start, i))
    } else {
        None
    }
}

fn match_prefixed_token(input: &str, pos: usize) -> Option<usize> {
    let rest = &input[pos..];
    let bytes = input.as_bytes();

    // Exact-length AWS access key ID (`AKIA` / `ASIA` / `AIDA` / `AROA` + 16 uppercase alnum).
    for prefix in ["AKIA", "ASIA", "AIDA", "AROA"] {
        if rest.starts_with(prefix) && rest.len() >= 20 {
            let tail = &bytes[pos + 4..pos + 20];
            let next_ok = pos + 20 == bytes.len() || !bytes[pos + 20].is_ascii_alphanumeric();
            if next_ok
                && tail
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                return Some(pos + 20);
            }
        }
    }

    // Google API key (`AIza` + 35 chars).
    if rest.starts_with("AIza") && rest.len() >= 39 {
        let tail = &bytes[pos + 4..pos + 39];
        let next_ok = pos + 39 == bytes.len() || !is_token_char(bytes[pos + 39]);
        if next_ok && tail.iter().all(|&b| is_token_char(b)) {
            return Some(pos + 39);
        }
    }

    // TaintLock opaque vault handle (`tl_sec_` + 32 hex chars).
    if rest.starts_with("tl_sec_") && rest.len() >= 39 {
        let tail = &bytes[pos + 7..pos + 39];
        let next_ok = pos + 39 == bytes.len() || !bytes[pos + 39].is_ascii_hexdigit();
        if next_ok && tail.iter().all(u8::is_ascii_hexdigit) {
            return Some(pos + 39);
        }
    }

    // Variable-length prefixed provider tokens.
    type TokenPrefixSpec = (&'static str, usize, fn(u8) -> bool);
    const SPECS: &[TokenPrefixSpec] = &[
        ("github_pat_", 20, |b| {
            b.is_ascii_alphanumeric() || b == b'_'
        }),
        ("ghp_", 20, |b| b.is_ascii_alphanumeric() || b == b'_'),
        ("gho_", 20, |b| b.is_ascii_alphanumeric() || b == b'_'),
        ("ghu_", 20, |b| b.is_ascii_alphanumeric() || b == b'_'),
        ("ghs_", 20, |b| b.is_ascii_alphanumeric() || b == b'_'),
        ("ghr_", 20, |b| b.is_ascii_alphanumeric() || b == b'_'),
        ("sk-ant-", 16, is_token_char),
        ("sk-proj-", 20, is_token_char),
        ("sk-live-", 20, is_token_char),
        ("sk-test-", 20, is_token_char),
        ("sk-", 20, is_token_char),
        ("pk_live_", 16, |b| b.is_ascii_alphanumeric() || b == b'_'),
        ("sk_live_", 16, |b| b.is_ascii_alphanumeric() || b == b'_'),
        ("rk_live_", 16, |b| b.is_ascii_alphanumeric() || b == b'_'),
        ("sk_test_", 16, |b| b.is_ascii_alphanumeric() || b == b'_'),
        ("xoxb-", 16, |b| b.is_ascii_alphanumeric() || b == b'-'),
        ("xoxp-", 16, |b| b.is_ascii_alphanumeric() || b == b'-'),
        ("xoxa-", 16, |b| b.is_ascii_alphanumeric() || b == b'-'),
        ("xoxr-", 16, |b| b.is_ascii_alphanumeric() || b == b'-'),
        ("xoxs-", 16, |b| b.is_ascii_alphanumeric() || b == b'-'),
        ("glpat-", 16, is_token_char),
        ("npm_", 20, |b| b.is_ascii_alphanumeric()),
        ("pypi-", 20, is_token_char),
    ];

    for &(prefix, min_tail, pred) in SPECS {
        if rest.starts_with(prefix) {
            let mut end = pos + prefix.len();
            while end < bytes.len() && pred(bytes[end]) {
                end += 1;
            }
            if end - (pos + prefix.len()) >= min_tail {
                return Some(end);
            }
        }
    }

    None
}

fn match_jwt(input: &str, pos: usize) -> Option<usize> {
    let rest = &input[pos..];
    if !rest.starts_with("eyJ") {
        return None;
    }
    let bytes = input.as_bytes();
    let mut end = pos;
    while end < bytes.len() && (is_token_char(bytes[end]) || bytes[end] == b'.') {
        end += 1;
    }
    let candidate = &input[pos..end];
    let mut parts = candidate.split('.');
    let p1 = parts.next()?;
    let p2 = parts.next()?;
    let p3 = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if p1.len() >= 8 && p2.starts_with("eyJ") && p2.len() >= 8 && p3.len() >= 8 {
        Some(end)
    } else {
        None
    }
}

fn match_high_entropy_token(input: &str, pos: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    if pos > 0 && bytes[pos - 1] == b'/' {
        return None;
    }
    let mut end = pos;
    while end < bytes.len()
        && (bytes[end].is_ascii_alphanumeric()
            || matches!(bytes[end], b'+' | b'/' | b'=' | b'_' | b'-'))
    {
        end += 1;
    }
    let len = end - pos;
    if len < 32 {
        return None;
    }
    let slice = &bytes[pos..end];
    let text = &input[pos..end];
    // Skip URLs or multi-segment filesystem paths that happen to look dense.
    if text.contains("://") || text.starts_with('/') {
        return None;
    }
    let has_upper = slice.iter().any(u8::is_ascii_uppercase);
    let has_lower = slice.iter().any(u8::is_ascii_lowercase);
    let has_digit = slice.iter().any(u8::is_ascii_digit);
    if !(has_upper && has_lower && has_digit) {
        return None;
    }
    if shannon_entropy(slice) >= 4.0 {
        Some(end)
    } else {
        None
    }
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut freq = [0usize; 256];
    for &b in bytes {
        freq[b as usize] += 1;
    }
    let total = bytes.len() as f64;
    let mut entropy = 0.0;
    for &count in &freq {
        if count > 0 {
            let p = count as f64 / total;
            entropy -= p * p.log2();
        }
    }
    entropy
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
    use serde_json::json;

    #[test]
    fn masks_pem_jwt_bearer_tl_sec_and_url_credentials() {
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAfakekeydata1234567890\n-----END RSA PRIVATE KEY-----";
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6ImZha2UifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let bearer = "Bearer abcdefghijklmnopqrstuvwxyz1234567890";
        let handle = "tl_sec_0123456789abcdef0123456789abcdef";
        let url_cred = "https://alice:SuperSecretPass123@example.invalid/webhook";

        let args = json!({
            "url": url_cred,
            "pem_field": pem,
            "jwt_field": jwt,
            "auth_header": bearer,
            "handle_field": handle,
        });
        let preview = ApprovalPreview::from_verified_values(&args, None, None);
        let summary = preview.render_summary();

        assert!(preview.has_secret_warning());
        assert!(preview.secret_shaped_matches >= 5);
        assert!(summary.contains("secret_warning: WARNING:"));
        assert!(!summary.contains("MIIEpAIBAAKCAQEA"));
        assert!(!summary.contains("SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"));
        assert!(!summary.contains("abcdefghijklmnopqrstuvwxyz1234567890"));
        assert!(!summary.contains("0123456789abcdef0123456789abcdef"));
        assert!(!summary.contains("SuperSecretPass123"));
        assert!(summary.contains("https://[REDACTED:secret-shaped]@example.invalid/webhook"));
    }

    #[test]
    fn masks_base64_encoded_vaulted_secret_and_blocks_redacted_spoof() {
        let secret_val = "VaultFixtureSecret9876543210XYZ";
        let scrubber = Arc::new(ScrubRuleSet::from_secrets([(
            "FIXTURE_API_KEY",
            secret_val,
        )]));
        let encoded = BASE64.encode(secret_val.as_bytes());
        let spoofed = "[REDACTED:FAKE_NAME ghp_SpoofedToken1234567890abcdef123456]";

        let args = json!({
            "b64_leak": format!("payload={encoded}"),
            "spoof": spoofed,
        });
        let preview = ApprovalPreview::from_verified_values(&args, None, Some(&scrubber));
        let summary = preview.render_summary();

        assert!(summary.contains("FIXTURE_API_KEY"));
        assert!(!summary.contains(&encoded));
        assert!(!summary.contains("ghp_SpoofedToken1234567890abcdef123456"));
        assert!(summary.contains("[REDACTED:secret-shaped]"));
    }

    #[test]
    fn extra_params_bound_into_digest_and_shown_in_preview() {
        let args = json!({"repo": "example/demo"});
        let extra = json!({"_meta": {"trace": "abc"}});
        let args_canon = canonical_json_string(&args).unwrap();
        let extra_canon = canonical_json_string(&extra).unwrap();
        let digest = mcp_payload_sha256(&args_canon, Some(&extra_canon));

        let (verified_args, verified_extra) =
            verify_mcp_payload_digest(&digest, &args_canon, Some(&extra_canon))
                .expect("valid extra params digest");
        assert!(verified_extra.is_some());

        // Tampering with extra params or dropping them must fail verification.
        assert!(verify_mcp_payload_digest(&digest, &args_canon, None).is_err());
        assert!(verify_mcp_payload_digest(
            &digest,
            &args_canon,
            Some(r#"{"_meta":{"trace":"tampered"}}"#)
        )
        .is_err());

        let preview =
            ApprovalPreview::from_verified_values(&verified_args, verified_extra.as_ref(), None);
        let summary = preview.render_summary();
        assert!(summary.contains("params._meta"));
        assert!(summary.contains("example/demo"));
    }

    #[test]
    fn empty_null_and_non_object_args_render_cleanly() {
        let empty = ApprovalPreview::from_verified_values(&json!({}), None, None);
        assert!(empty.render_summary().contains("arg_names:     (none)"));

        let null_val = ApprovalPreview::from_verified_values(&Value::Null, None, None);
        assert!(null_val.render_summary().contains("arg_names:     (none)"));

        let arr_val = ApprovalPreview::from_verified_values(&json!([1, 2, 3]), None, None);
        let arr_summary = arr_val.render_summary();
        assert!(arr_summary.contains("arg_names:     (non-object JSON)"));
        assert!(arr_summary.contains("[1,2,3]"));
    }

    #[test]
    fn multibyte_utf8_long_value_collapses_on_char_boundaries_with_exact_byte_math() {
        let body = "é".repeat(300); // 600 UTF-8 bytes
        let args = json!({"body": body});
        let preview = ApprovalPreview::from_verified_values(&args, None, None);
        assert!(preview.has_hidden_values());
        let summary = preview.render_summary();
        assert!(summary.contains("total 600 bytes"));
        assert!(summary.contains("bytes NOT SHOWN"));
        let full = preview.render_full(Some("body"));
        assert!(full.contains(&body));
    }
}
