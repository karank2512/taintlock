use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::fmt;
use std::ops::Range;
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
    /// For each first byte, the patterns that start with it, longest first. Empty without patterns.
    by_first_byte: Vec<Vec<usize>>,
}

/// A match in a text: where it is, and which secret it is a form of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretSpan {
    pub start: usize,
    pub end: usize,
    pub secret: String,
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
        Self::from_patterns(patterns)
    }

    /// Rules that replace each token, in every form a secret is looked for in, with
    /// `[PHANTOM:<name>]`.
    pub(crate) fn from_tokens<'a, I>(tokens: I) -> Self
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let labelled = tokens.into_iter().flat_map(|(name, token)| {
            let label = phantom_label(name);
            build_secret_patterns(name, token)
                .into_iter()
                .map(move |pattern| ScrubPattern {
                    replacement: label.as_bytes().to_vec(),
                    ..pattern
                })
        });
        Self::from_patterns(labelled.collect())
    }

    fn from_patterns(mut patterns: Vec<ScrubPattern>) -> Self {
        // Longest patterns first so overlapping prefixes prefer the longest match.
        patterns.sort_by(|a, b| b.bytes.len().cmp(&a.bytes.len()));
        let max_pattern_len = patterns.iter().map(|p| p.bytes.len()).max().unwrap_or(0);
        let mut by_first_byte = Vec::new();
        if !patterns.is_empty() {
            by_first_byte.resize_with(256, Vec::new);
            for (index, pattern) in patterns.iter().enumerate() {
                by_first_byte[usize::from(pattern.bytes[0])].push(index);
            }
        }
        Self {
            patterns,
            max_pattern_len,
            by_first_byte,
        }
    }

    /// These rules and exact values that stand for a secret, such as a header made from it.
    pub(crate) fn with_exact<'a, I>(&self, values: I) -> Self
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let exact = values.into_iter().filter(|(_, value)| !value.is_empty());
        let exact = exact.map(|(name, value)| ScrubPattern::new(name, value.as_bytes().to_vec()));
        let mut patterns = self.patterns.clone();
        patterns.extend(exact);
        Self::from_patterns(patterns)
    }

    /// What a caller that cuts a text into segments has to repeat, so that no match is cut. It is
    /// rounded up to a power of two and tells only a coarse bound of the longest secret.
    pub(crate) fn segment_overlap(&self) -> usize {
        match self.max_pattern_len {
            0 => 0,
            len => (len - 1).max(1).next_power_of_two(),
        }
    }

    /// Every match, in order and without overlap. At one place the longest pattern counts.
    pub fn find_spans(&self, input: &[u8]) -> Vec<SecretSpan> {
        let mut spans = Vec::new();
        let mut pos = 0;
        while pos < input.len() {
            match self.longest_match(&input[pos..]) {
                Some(pattern) => {
                    spans.push(SecretSpan {
                        start: pos,
                        end: pos + pattern.bytes.len(),
                        secret: pattern.secret_name.clone(),
                    });
                    pos += pattern.bytes.len();
                }
                None => pos += 1,
            }
        }
        spans
    }

    /// The name of a secret that `input` holds in any known form.
    pub(crate) fn first_match(&self, input: &[u8]) -> Option<&str> {
        (0..input.len())
            .find_map(|pos| self.longest_match(&input[pos..]))
            .map(|pattern| pattern.secret_name.as_str())
    }

    fn candidates(&self, slice: &[u8]) -> impl Iterator<Item = &ScrubPattern> {
        let listed = slice
            .first()
            .and_then(|first| self.by_first_byte.get(usize::from(*first)));
        listed
            .into_iter()
            .flatten()
            .map(|index| &self.patterns[*index])
    }

    fn longest_match(&self, slice: &[u8]) -> Option<&ScrubPattern> {
        self.candidates(slice)
            .find(|pattern| slice.starts_with(&pattern.bytes))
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

/// Join matches that overlap, for example because a text was searched in overlapping pieces. Each
/// result keeps every name that it stands for.
pub(crate) fn join_spans(mut spans: Vec<SecretSpan>) -> Vec<(Range<usize>, Vec<String>)> {
    spans.sort_by_key(|span| (span.start, Reverse(span.end)));
    let mut joined: Vec<(Range<usize>, Vec<String>)> = Vec::new();
    for span in spans {
        match joined.last_mut() {
            Some((range, names)) if span.start < range.end => {
                range.end = range.end.max(span.end);
                merge_unique(names, vec![span.secret]);
            }
            _ => joined.push((span.start..span.end, vec![span.secret])),
        }
    }
    joined
}

/// `text` with every range replaced by the label of its names, and all names found. `None` if a
/// range does not fit the text.
pub(crate) fn redact_spans(text: &str, spans: Vec<SecretSpan>) -> Option<(String, Vec<String>)> {
    let mut out = String::with_capacity(text.len());
    let mut found = Vec::new();
    let mut done = 0;
    for (range, names) in join_spans(spans) {
        if range.is_empty() {
            return None;
        }
        out.push_str(text.get(done..range.start)?);
        text.get(range.clone())?;
        for name in &names {
            out.push_str(&format!("[REDACTED:{name}]"));
        }
        done = range.end;
        merge_unique(&mut found, names);
    }
    out.push_str(text.get(done..)?);
    Some((out, found))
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

            if let Some(matched) = self.rules.longest_match(slice) {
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
            .candidates(slice)
            .any(|pat| pat.bytes.len() > slice.len() && pat.bytes.starts_with(slice))
    }
}

/// The inert text that stands for a phantom token wherever one would be stored or shown.
pub(crate) fn phantom_label(name: &str) -> String {
    format!("[PHANTOM:{name}]")
}

/// A shorter secret would give Base64 pieces that ordinary text can hold.
const MIN_ALIGNED_SECRET_LEN: usize = 8;

/// The characters of a Base64 text that depend on `raw` alone, when `raw` stands at each of the
/// three places within a group of three bytes and something else may follow it.
fn aligned_base64(raw: &[u8], engine: &impl Engine) -> Vec<Vec<u8>> {
    (0..3)
        .map(|lead| {
            let mut padded = Zeroizing::new(vec![0u8; lead]);
            padded.extend_from_slice(raw);
            let text = Zeroizing::new(engine.encode(padded.as_slice()).into_bytes());
            let first = (lead * 8).div_ceil(6);
            text[first..padded.len() * 8 / 6].to_vec()
        })
        .collect()
}

fn hex(raw: &[u8], uppercase: bool) -> Vec<u8> {
    let digits = match uppercase {
        true => b"0123456789ABCDEF",
        false => b"0123456789abcdef",
    };
    let pair = |byte: &u8| {
        [
            digits[usize::from(byte >> 4)],
            digits[usize::from(byte & 15)],
        ]
    };
    raw.iter().flat_map(pair).collect()
}

/// Precompute the byte patterns of one secret: raw, Base64 (standard and URL-safe, padded and not,
/// and at every alignment inside a longer text), percent-encoded, hex and JSON-escaped.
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

    if raw_bytes.len() >= MIN_ALIGNED_SECRET_LEN {
        unique.extend(aligned_base64(raw_bytes, &STANDARD_NO_PAD));
        unique.extend(aligned_base64(raw_bytes, &URL_SAFE_NO_PAD));
    }
    unique.insert(hex(raw_bytes, false));
    unique.insert(hex(raw_bytes, true));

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

#[cfg(test)]
mod tests {
    use super::*;

    const SECRETS: [(&str, &str); 4] = [
        ("A", "fixture+value/0001=\"x\""),
        ("B", "fixture+value"),
        ("C", "abcdabcdabce"),
        ("D", "four"),
    ];

    fn rules() -> Arc<ScrubRuleSet> {
        Arc::new(ScrubRuleSet::from_secrets(SECRETS))
    }

    struct Random(u64);

    impl Random {
        fn below(&mut self, count: usize) -> usize {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            (self.0 >> 33) as usize % count
        }
    }

    /// Text that is full of whole, cut and overlapping patterns.
    fn corpus(rules: &ScrubRuleSet, random: &mut Random) -> Vec<u8> {
        let mut text = Vec::new();
        for _ in 0..random.below(12) {
            let pattern = &rules.patterns[random.below(rules.patterns.len())].bytes;
            let cut = match random.below(3) {
                0 => random.below(pattern.len()),
                _ => pattern.len(),
            };
            text.extend_from_slice(&pattern[..cut]);
            text.extend((0..random.below(3)).map(|_| b"abcf "[random.below(5)]));
        }
        text
    }

    #[test]
    fn u6_spans_are_what_the_stream_redacts() {
        let rules = rules();
        let mut random = Random(6);
        for _ in 0..500 {
            let text = corpus(&rules, &mut random);
            let mut scrubber = SlidingWindowScrubber::new(Arc::clone(&rules));
            let mut streamed = Vec::new();
            let mut rest = text.as_slice();
            while !rest.is_empty() {
                let (chunk, tail) = rest.split_at(1 + random.below(rest.len()));
                streamed.extend(scrubber.push_chunk(chunk).bytes);
                rest = tail;
            }
            streamed.extend(scrubber.finish().bytes);

            let mut expected = Vec::new();
            let mut done = 0;
            for span in rules.find_spans(&text) {
                expected.extend_from_slice(&text[done..span.start]);
                expected.extend(format!("[REDACTED:{}]", span.secret).into_bytes());
                done = span.end;
            }
            expected.extend_from_slice(&text[done..]);
            assert_eq!(
                String::from_utf8_lossy(&streamed),
                String::from_utf8_lossy(&expected)
            );
            let named = rules.first_match(&text).is_some();
            assert_eq!(named, !rules.find_spans(&text).is_empty());
        }
    }

    #[test]
    fn u7_the_index_finds_what_a_full_scan_finds() {
        let rules = rules();
        let mut random = Random(7);
        for _ in 0..500 {
            let text = corpus(&rules, &mut random);
            for pos in 0..text.len() {
                // The patterns are sorted by length, so the first one is the longest.
                let all = rules
                    .patterns
                    .iter()
                    .find(|p| text[pos..].starts_with(&p.bytes));
                let found = rules.longest_match(&text[pos..]);
                assert_eq!(all.map(|p| &p.bytes), found.map(|p| &p.bytes));
            }
        }
    }

    #[test]
    fn u6_s9_hex_and_base64_are_found_at_every_alignment() {
        let (name, secret) = SECRETS[0];
        let rules = Arc::new(ScrubRuleSet::from_secrets([(name, secret)]));
        for (lead, tail) in (0..7).flat_map(|lead| (0..7).map(move |tail| (lead, tail))) {
            let plain = format!("{}{secret}{}", "u".repeat(lead), "v".repeat(tail));
            for text in [
                STANDARD.encode(&plain),
                STANDARD_NO_PAD.encode(&plain),
                URL_SAFE.encode(&plain),
                URL_SAFE_NO_PAD.encode(&plain),
                String::from_utf8(hex(plain.as_bytes(), false)).unwrap(),
                String::from_utf8(hex(plain.as_bytes(), true)).unwrap(),
            ] {
                let (clean, names) = rules.scrub_str(&text);
                assert_eq!(names, [name], "{lead} {tail} {text}");
                // At most the characters that the neighbours share with the secret are left.
                let left = clean.replace("[REDACTED:A]", "").len();
                assert!(left <= 2 * (lead + tail) + 6, "{lead} {tail} {clean}");
            }
        }
    }

    #[test]
    fn a_short_secret_has_no_base64_pieces() {
        let rules = ScrubRuleSet::from_secrets([("D", "four")]);
        assert!(rules.patterns.iter().all(|pattern| pattern.len() >= 4));
        assert!(rules.first_match(b"Zm91").is_none());
        assert!(rules
            .first_match(STANDARD.encode("four").as_bytes())
            .is_some());
    }

    #[test]
    fn m12_overlapping_matches_become_one() {
        let span = |start, end, secret: &str| SecretSpan {
            start,
            end,
            secret: secret.to_string(),
        };
        let found = vec![
            span(10, 14, "B"),
            span(2, 6, "A"),
            span(2, 8, "B"),
            span(6, 8, "A"),
            span(8, 9, "C"),
            span(2, 8, "B"),
        ];
        let joined = join_spans(found.clone());
        let names = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        assert_eq!(
            joined,
            [
                (2..8, names(&["B", "A"])),
                (8..9, names(&["C"])),
                (10..14, names(&["B"]))
            ]
        );
        let (text, names) = redact_spans("0123456789abcdef", found).unwrap();
        assert_eq!(
            text,
            "01[REDACTED:B][REDACTED:A][REDACTED:C]9[REDACTED:B]ef"
        );
        assert_eq!(names, ["B", "A", "C"]);
        // A range that does not fit the text is an error and not a guess.
        assert!(redact_spans("é", vec![span(1, 2, "A")]).is_none());
        assert!(redact_spans("ab", vec![span(1, 3, "A")]).is_none());
        assert!(redact_spans("ab", vec![span(1, 1, "A")]).is_none());
    }

    #[test]
    fn u11_rules_and_patterns_print_no_secret() {
        let rules = rules();
        let text = format!("{rules:?} {:?}", rules.patterns);
        for (_, secret) in SECRETS {
            assert!(!text.contains(secret), "{text}");
        }
    }
}
