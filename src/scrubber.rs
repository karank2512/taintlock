use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use zeroize::Zeroizing;

/// A single precomputed byte pattern for one encoding of a vaulted secret.
/// Custom Debug never prints pattern bytes.
#[derive(Clone)]
pub struct ScrubPattern {
    secret_name: String,
    bytes: Zeroizing<Vec<u8>>,
    replacement: Vec<u8>,
}

impl ScrubPattern {
    fn new(secret_name: &str, bytes: Vec<u8>) -> Self {
        let replacement = format!("[REDACTED:{}]", secret_name).into_bytes();
        Self {
            secret_name: secret_name.to_string(),
            bytes: Zeroizing::new(bytes),
            replacement,
        }
    }

    pub fn secret_name(&self) -> &str {
        &self.secret_name
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl fmt::Debug for ScrubPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScrubPattern")
            .field("secret_name", &self.secret_name)
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// Immutable set of scrub patterns across all vaulted secrets, sorted longest-first.
#[derive(Clone, Default)]
pub struct ScrubRuleSet {
    patterns: Vec<ScrubPattern>,
    max_pattern_len: usize,
}

impl fmt::Debug for ScrubRuleSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScrubRuleSet")
            .field("pattern_count", &self.patterns.len())
            .field("max_pattern_len", &self.max_pattern_len)
            .finish()
    }
}

impl ScrubRuleSet {
    pub fn empty() -> Self {
        Self::default()
    }

    /// Build a rule set from `(secret_name, raw_secret_value)` pairs.
    pub fn from_secrets<'a, I>(secrets: I) -> Self
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let mut patterns = Vec::new();
        for (name, raw) in secrets {
            patterns.extend(build_secret_patterns(name, raw));
        }
        // Longest patterns first so overlapping prefixes prefer the longest match.
        patterns.sort_by(|a, b| b.bytes.len().cmp(&a.bytes.len()));
        let max_pattern_len = patterns.iter().map(|p| p.bytes.len()).max().unwrap_or(0);
        Self {
            patterns,
            max_pattern_len,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    pub fn pattern_count(&self) -> usize {
        self.patterns.len()
    }

    pub fn max_pattern_len(&self) -> usize {
        self.max_pattern_len
    }

    /// One-shot convenience scrubber backed by the streaming state machine.
    pub fn scrub_bytes(self: &Arc<Self>, input: &[u8]) -> ScrubChunkOutput {
        let mut scrubber = SlidingWindowScrubber::new(Arc::clone(self));
        let mut out = scrubber.push_chunk(input);
        let tail = scrubber.finish();
        out.bytes.extend_from_slice(&tail.bytes);
        merge_unique(&mut out.redacted_secrets, tail.redacted_secrets);
        out
    }

    /// One-shot string scrubber for HTTP header values.
    pub fn scrub_str(self: &Arc<Self>, input: &str) -> (String, Vec<String>) {
        let result = self.scrub_bytes(input.as_bytes());
        let text = String::from_utf8_lossy(&result.bytes).into_owned();
        (text, result.redacted_secrets)
    }
}

/// Output produced from one streaming scrubber step.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ScrubChunkOutput {
    pub bytes: Vec<u8>,
    pub redacted_secrets: Vec<String>,
}

/// Prefix-aware streaming sliding-window byte scrubber.
///
/// Safe non-prefix bytes flush immediately (zero SSE buffering lag), while any
/// trailing bytes that could complete a secret pattern in the next chunk stay
/// buffered in zeroized memory until resolved or flushed at EOF via `finish`.
pub struct SlidingWindowScrubber {
    rules: Arc<ScrubRuleSet>,
    pending: Zeroizing<Vec<u8>>,
}

impl SlidingWindowScrubber {
    pub fn new(rules: Arc<ScrubRuleSet>) -> Self {
        Self {
            rules,
            pending: Zeroizing::new(Vec::new()),
        }
    }

    /// Feed a new stream chunk and immediately receive all safe scrubbed bytes.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> ScrubChunkOutput {
        if self.rules.is_empty() {
            return ScrubChunkOutput {
                bytes: chunk.to_vec(),
                redacted_secrets: Vec::new(),
            };
        }
        if !chunk.is_empty() {
            self.pending.extend_from_slice(chunk);
        }
        self.drain(false)
    }

    /// Flush all remaining buffered bytes at stream EOF, applying any final matches.
    pub fn finish(mut self) -> ScrubChunkOutput {
        if self.rules.is_empty() {
            return ScrubChunkOutput::default();
        }
        self.drain(true)
    }

    fn drain(&mut self, is_eof: bool) -> ScrubChunkOutput {
        let mut output = Vec::with_capacity(self.pending.len());
        let mut redacted = Vec::new();
        let mut pos = 0usize;

        while pos < self.pending.len() {
            let slice = &self.pending[pos..];

            if !is_eof && self.is_strict_prefix_of_any_pattern(slice) {
                break;
            }

            if let Some(matched) = self.find_longest_full_match(slice) {
                output.extend_from_slice(&matched.replacement);
                if !redacted.iter().any(|name| name == &matched.secret_name) {
                    redacted.push(matched.secret_name.clone());
                }
                pos += matched.bytes.len();
            } else {
                output.push(self.pending[pos]);
                pos += 1;
            }
        }

        if pos > 0 {
            self.pending.drain(..pos);
        }

        ScrubChunkOutput {
            bytes: output,
            redacted_secrets: redacted,
        }
    }

    fn is_strict_prefix_of_any_pattern(&self, slice: &[u8]) -> bool {
        if slice.is_empty() || slice.len() >= self.rules.max_pattern_len {
            return false;
        }
        self.rules
            .patterns
            .iter()
            .any(|pat| pat.bytes.len() > slice.len() && pat.bytes.starts_with(slice))
    }

    fn find_longest_full_match(&self, slice: &[u8]) -> Option<&ScrubPattern> {
        // Patterns are pre-sorted longest-first.
        self.rules
            .patterns
            .iter()
            .find(|pat| slice.starts_with(pat.bytes.as_slice()))
    }
}

/// Precompute raw, Base64 (standard/URL-safe, padded/unpadded), URL-encoded
/// (uppercase/lowercase hex), and JSON-escaped byte patterns for one secret.
pub fn build_secret_patterns(secret_name: &str, raw_secret: &str) -> Vec<ScrubPattern> {
    if raw_secret.is_empty() {
        return Vec::new();
    }

    let raw_bytes = raw_secret.as_bytes();
    let mut unique: BTreeSet<Vec<u8>> = BTreeSet::new();

    // 1. Raw bytes
    unique.insert(raw_bytes.to_vec());

    // 2. Standard and URL-safe Base64 (padded and unpadded)
    unique.insert(STANDARD.encode(raw_bytes).into_bytes());
    unique.insert(STANDARD_NO_PAD.encode(raw_bytes).into_bytes());
    unique.insert(URL_SAFE.encode(raw_bytes).into_bytes());
    unique.insert(URL_SAFE_NO_PAD.encode(raw_bytes).into_bytes());

    // 3. RFC 3986 percent-encoding (both uppercase and lowercase hex)
    unique.insert(percent_encode_rfc3986(raw_bytes, true).into_bytes());
    unique.insert(percent_encode_rfc3986(raw_bytes, false).into_bytes());

    // 4. JSON string escaping (standard and slash-escaped)
    if let Ok(json_quoted) = serde_json::to_string(raw_secret) {
        if json_quoted.len() >= 2 {
            let inner = &json_quoted[1..json_quoted.len() - 1];
            unique.insert(inner.as_bytes().to_vec());
            if inner.contains('/') {
                unique.insert(inner.replace('/', "\\/").into_bytes());
            }
        }
    }

    unique
        .into_iter()
        .filter(|bytes| !bytes.is_empty())
        .map(|bytes| ScrubPattern::new(secret_name, bytes))
        .collect()
}

fn percent_encode_rfc3986(input: &[u8], uppercase: bool) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for &b in input {
        if is_rfc3986_unreserved(b) {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            if uppercase {
                let _ = write!(&mut out, "%{:02X}", b);
            } else {
                let _ = write!(&mut out, "%{:02x}", b);
            }
        }
    }
    out
}

fn is_rfc3986_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn merge_unique(target: &mut Vec<String>, additions: Vec<String>) {
    for item in additions {
        if !target.contains(&item) {
            target.push(item);
        }
    }
}
