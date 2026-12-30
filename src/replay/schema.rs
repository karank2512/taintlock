//! `replay_schema_version: 1`: the redacted event trace. Every value is a number, a member of a
//! closed set, a policy hash, or an alias. There is no free-text field, so a trace cannot carry
//! paths, payloads or terminal control sequences, and an unknown field or value is an error.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::audit::AuditSurface;
use crate::config::{Config, McpServerConfig, TaintSourceClass};
use crate::error::Result;
use crate::lockfile::{canonical_json_string, validate_raw_sha256_hex};
use crate::taint::{PreHumanVerdict, SinkKind, EVALUATOR_VERSION};

use super::replay_error;

pub const REPLAY_SCHEMA_VERSION: u64 = 1;
/// Stands in for a rule or evaluator name this version does not know.
pub const UNRECOGNIZED: &str = "unrecognized";
/// Every rule `evaluate_sink_policy` can name.
pub const RULE_IDS: [&str; 5] = [
    "tier0_local",
    "tier0_llm_host",
    "clean_session_allow",
    "untrusted_sink_deny",
    "untrusted_sink_prompt",
];
pub const HTTP_METHODS: [&str; 7] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
pub const SHELL_COMMANDS: [&str; 3] = ["git", "gh", "ssh"];

macro_rules! closed_set {
    ($(#[$meta:meta])* $name:ident {
        $($(#[$variant_meta:meta])* $variant:ident),+ $(,)?
    }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($(#[$variant_meta])* $variant),+ }
    };
}

closed_set!(HeaderTag { Header });
closed_set!(SourceFormat {
    AuditJsonl,
    Fixture
});
closed_set!(Split { Dev, Holdout });
closed_set!(Verdict {
    Allow,
    Prompt,
    Deny
});
closed_set!(Channel {
    Http,
    McpTool,
    McpResource,
    LocalFile,
    VendorHook
});
closed_set!(Basis {
    ToolPolicy,
    ServerDefault,
    ResourceRule,
    MissingMetadataDefault,
    HostAllowlist,
    HostDefault,
    ConservativePretool,
    OrphanCompletion,
    ResumedContext,
});
closed_set!(
    /// What kind of call a hook announced. The command, and whether it ran, are never part of it.
    HookCall {
        Shell,
        /// A shell command in the text of a skill.
        SkillShell,
        /// A shell call the supervisor refused for a reason that no policy setting changes.
        RefusedShell,
        /// A call of a configured MCP tool that the supervisor refused for such a reason.
        RefusedMcp,
        NotShell,
    }
);
closed_set!(OriginStatus {
    Matched,
    Missing,
    Invalid,
    Unmatched
});
closed_set!(Label {
    Untrusted,
    Sensitive
});
closed_set!(ClearedBy { Human, Admin });
closed_set!(DuplicateKind {
    McpProxyReadCopy,
    McpProxyDenialCopy
});
closed_set!(
    /// What happened after the policy verdict. Never compared with a replayed verdict.
    Human {
        NotConsulted,
        AllowedOnce,
        ClearedAndAllowed,
        /// Refused by a person, a missing terminal or `--non-interactive deny`. The audit does
        /// not say which.
        NotApproved,
        Held,
        Unknown,
    }
);
closed_set!(
    /// What the record says about an effect. An allowed action is not evidence that it happened.
    Effect {
        NotRecorded,
        PendingRecord,
        LocalReceiptVerified
    }
);
closed_set!(GapReason {
    UnrecognizedEvent,
    RecordsMissing
});
closed_set!(
    /// Why a decision is not compared, or why no candidate verdict is given.
    Reason {
        PreHumanVerdictAmbiguous,
        MissingReplayFields,
        IncompleteRecord,
        NotAPolicyDecision,
        EvaluationRecordMissing,
        SessionStartMissing,
        StateUnknownAfterGap,
        PolicyUnknown,
        PolicyHashMismatch,
        EvaluatorVersionMismatch,
        CandidateInputNotRecorded,
        DependentOnDivergentPath,
        DependentOnUnknownDecision,
        HookCallNotRecorded,
        PossiblyGatedCall,
    }
);

impl Reason {
    /// The kind of uncertainty, for a summary.
    pub fn cause(self) -> &'static str {
        match self {
            Self::PreHumanVerdictAmbiguous
            | Self::MissingReplayFields
            | Self::IncompleteRecord
            | Self::EvaluationRecordMissing
            | Self::SessionStartMissing
            | Self::StateUnknownAfterGap
            | Self::PolicyUnknown
            | Self::CandidateInputNotRecorded
            | Self::HookCallNotRecorded => "evidence_incomplete",
            Self::PolicyHashMismatch | Self::EvaluatorVersionMismatch => "recorded_differently",
            Self::NotAPolicyDecision => "no_policy_decision",
            Self::DependentOnDivergentPath => "after_changed_decision",
            Self::DependentOnUnknownDecision => "after_unknown_decision",
            Self::PossiblyGatedCall => "after_possibly_gated_call",
        }
    }

    pub fn explain(self) -> &'static str {
        match self {
            Self::PreHumanVerdictAmbiguous => {
                "older refusal: the record does not say whether policy denied it or review was refused"
            }
            Self::MissingReplayFields => {
                "older record without the pre-human verdict, rule and state revision"
            }
            Self::IncompleteRecord => "a field the comparison needs is absent or not recognised",
            Self::NotAPolicyDecision => "refused because the supervisor gave no policy answer",
            Self::EvaluationRecordMissing => {
                "the proxy logged a refusal, but the supervisor's own record is not in this trace"
            }
            Self::SessionStartMissing => "no session start, so the policy and first state are unknown",
            Self::StateUnknownAfterGap => "an earlier record in this session is missing or unreadable",
            Self::PolicyUnknown => "the session does not name the policy it used",
            Self::PolicyHashMismatch => "the supplied policy is not the one this session recorded",
            Self::EvaluatorVersionMismatch => "recorded by a different evaluator version",
            Self::CandidateInputNotRecorded => {
                "the candidate policy depends on something this trace does not contain"
            }
            Self::DependentOnDivergentPath => {
                "follows a changed decision, so the recorded events may not have happened"
            }
            Self::DependentOnUnknownDecision => "follows a decision whose result is unknown",
            Self::HookCallNotRecorded => {
                "a hooked call may have been a shell call, which the candidate refuses; the trace does not say"
            }
            Self::PossiblyGatedCall => {
                "the candidate might gate a call that left no decision; the trace does not settle it"
            }
        }
    }
}

impl From<PreHumanVerdict> for Verdict {
    fn from(v: PreHumanVerdict) -> Self {
        match v {
            PreHumanVerdict::Allow => Self::Allow,
            PreHumanVerdict::Prompt => Self::Prompt,
            PreHumanVerdict::Deny => Self::Deny,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fixture {
    /// `F1` to `F8`.
    pub family: String,
    pub seed: u64,
    pub split: Split,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    #[serde(rename = "type")]
    pub tag: HeaderTag,
    pub replay_schema_version: u64,
    pub source_format: SourceFormat,
    pub chain_verified: bool,
    /// Number of events that follow, so a shortened trace is detected.
    pub records: u64,
    /// Policy whose sorted entries the `p` aliases number. Only its holder can name them.
    pub alias_policy_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixture: Option<Fixture>,
}

/// One event per source record, under the same sequence number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub seq: u64,
    pub session: String,
    /// Annotation only. Taint is session-wide, so a task never limits it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<String>,
    pub event: Body,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Body {
    SessionStart {
        policy_sha256: Option<String>,
        evaluator_version: Option<String>,
    },
    SessionEnd,
    SessionInterrupted,
    Source(Source),
    TaintMark {
        label: Label,
        state_seq: Option<u64>,
        /// The `source` event that caused the mark, when the records link them.
        source_seq: Option<u64>,
    },
    TaintClear {
        by: ClearedBy,
        state_seq: Option<u64>,
        action: Option<String>,
    },
    SinkProposal(Box<Proposal>),
    /// A second record of something already counted.
    Duplicate {
        of: u64,
        kind: DuplicateKind,
    },
    /// A known record that carries no source, state or sink decision.
    NonDecision,
    Gap {
        reason: GapReason,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub channel: Channel,
    pub host: Option<String>,
    pub server: Option<String>,
    pub tool: Option<String>,
    pub method: Option<String>,
    pub classification: Option<TaintSourceClass>,
    pub basis: Option<Basis>,
    pub rule: Option<String>,
    pub origin_status: Option<OriginStatus>,
    pub raised_state: Option<bool>,
    /// Whether the component that classified the read used the session's policy.
    pub session_policy: Option<bool>,
    /// Only for a call that a hook announced. Traces exported before this field existed lack it,
    /// and so do records that do not settle it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook_call: Option<HookCall>,
}

impl Source {
    /// Whether a hook announced a call here. A completion that nobody announced and the context of
    /// a resumed session are reported by hooks too, but no call was up for a decision.
    pub fn is_announced_call(&self) -> bool {
        self.channel == Channel::VendorHook
            && !matches!(
                self.basis,
                Some(Basis::OrphanCompletion | Basis::ResumedContext)
            )
    }

    /// Whether a hook announced a call of a configured MCP tool that only a policy could refuse. In a
    /// trace from before `refused_mcp` existed, a call refused for another reason looks the same.
    pub fn is_open_mcp_announcement(&self) -> bool {
        self.is_announced_call()
            && self.server.is_some()
            && self.hook_call != Some(HookCall::RefusedMcp)
    }

    /// Whether this is a shell call that nothing but the shell rule of a policy could refuse.
    /// `None` if the trace does not say.
    pub fn is_open_shell_call(&self) -> Option<bool> {
        if !self.is_announced_call() || self.server.is_some() {
            return Some(false);
        }
        let kind = self.hook_call?;
        Some(matches!(kind, HookCall::Shell | HookCall::SkillShell))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recorded {
    pub verdict: Option<Verdict>,
    pub rule: Option<String>,
    pub sink_kind: Option<SinkKind>,
    pub state_seq: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    pub surface: AuditSurface,
    /// Equal aliases mean the same action was proposed again.
    pub action: Option<String>,
    pub host: Option<String>,
    pub server: Option<String>,
    pub tool: Option<String>,
    pub command: Option<String>,
    pub method: Option<String>,
    pub recorded: Recorded,
    /// Verdict implied by an older event name. Shown, never counted as agreement.
    pub inferred_verdict: Option<Verdict>,
    pub evidence_gap: Option<Reason>,
    pub duplicate_hold: bool,
    pub human: Human,
    pub effect: Effect,
}

/// Replaces names with aliases. A name in the recorded policy gets its position there (`p`), so
/// the policy's holder can read it back; any other name gets an order-of-appearance number.
#[derive(Debug, Clone)]
pub struct Aliases {
    hosts: Vec<String>,
    servers: Vec<McpServerConfig>,
    seen: BTreeMap<(&'static str, String), String>,
    /// `x`: seen in the trace. `c`: appears only in a policy.
    fresh: char,
    /// False when `p` aliases in a loaded trace refer to some other policy.
    pub usable: bool,
}

impl Aliases {
    pub fn new(policy: &Config, fresh: char) -> Self {
        let hosts: BTreeSet<&String> = policy
            .egress
            .llm_hosts
            .iter()
            .chain(&policy.taint.trusted_read_hosts)
            .collect();
        let mut servers = policy.mcp_servers.clone();
        servers.sort_by(|a, b| a.name.cmp(&b.name));
        Self {
            hosts: hosts.into_iter().cloned().collect(),
            servers,
            seen: BTreeMap::new(),
            fresh,
            usable: true,
        }
    }

    pub fn set_fresh(&mut self, fresh: char) {
        self.fresh = fresh;
    }

    pub fn known_hosts(&self) -> &[String] {
        &self.hosts
    }

    pub fn fresh_alias(&mut self, kind: &'static str, raw: &str) -> String {
        let key = (kind, raw.to_string());
        if let Some(alias) = self.seen.get(&key) {
            return alias.clone();
        }
        let prefix = format!("{kind}:{}", self.fresh);
        let n = self
            .seen
            .iter()
            .filter(|((k, _), a)| *k == kind && a.starts_with(&prefix))
            .count();
        let alias = format!("{prefix}{n}");
        self.seen.insert(key, alias.clone());
        alias
    }

    pub fn host(&mut self, raw: &str, in_policy: bool) -> String {
        match self.hosts.iter().position(|h| h == raw) {
            Some(i) if in_policy => format!("host:p{i}"),
            _ => self.fresh_alias("host", raw),
        }
    }

    pub fn server(&mut self, raw: &str, in_policy: bool) -> String {
        match self.servers.iter().position(|s| s.name == raw) {
            Some(i) if in_policy => format!("srv:p{i}"),
            _ => self.fresh_alias("srv", raw),
        }
    }

    pub fn tool(&mut self, server: &str, raw: &str, in_policy: bool) -> String {
        let at = self
            .servers
            .iter()
            .enumerate()
            .find(|(_, s)| s.name == server)
            .and_then(|(i, s)| Some((i, tool_names(s).iter().position(|t| *t == raw)?)));
        match at {
            Some((s, t)) if in_policy => format!("tool:p{s}.{t}"),
            _ => self.fresh_alias("tool", &format!("{server}\n{raw}")),
        }
    }

    pub fn rule(&mut self, server: &str, id: &str, in_policy: bool) -> String {
        let at = self
            .servers
            .iter()
            .enumerate()
            .find(|(_, s)| s.name == server)
            .and_then(|(i, s)| Some((i, s.resource_rules.iter().position(|r| r.id == id)?)));
        match at {
            Some((s, r)) if in_policy => format!("rule:p{s}.{r}"),
            _ => self.fresh_alias("rule", &format!("{server}\n{id}")),
        }
    }

    fn fresh_name(&self, kind: &str, alias: &str) -> Option<&str> {
        self.seen
            .iter()
            .find(|((k, _), a)| *k == kind && *a == alias)
            .map(|((_, raw), _)| raw.as_str())
    }

    pub fn host_name(&self, alias: &str) -> Option<&str> {
        match position(alias, "host:p") {
            Some((i, _)) if self.usable => self.hosts.get(i).map(String::as_str),
            Some(_) => None,
            None => self.fresh_name("host", alias),
        }
    }

    pub fn server_name(&self, alias: &str) -> Option<&str> {
        match position(alias, "srv:p") {
            Some((i, _)) if self.usable => self.servers.get(i).map(|s| s.name.as_str()),
            Some(_) => None,
            None => self.fresh_name("srv", alias),
        }
    }

    pub fn tool_name(&self, alias: &str) -> Option<&str> {
        match position(alias, "tool:p") {
            Some((s, Some(t))) if self.usable => {
                tool_names(self.servers.get(s)?).into_iter().nth(t)
            }
            Some(_) => None,
            None => self
                .fresh_name("tool", alias)
                .and_then(|raw| raw.split_once('\n'))
                .map(|(_, tool)| tool),
        }
    }

    pub fn rule_index(&self, alias: &str) -> Option<usize> {
        match position(alias, "rule:p") {
            Some((_, r)) if self.usable => r,
            _ => None,
        }
    }
}

/// Tools a policy names for one server, in the order their aliases count.
pub fn tool_names(server: &McpServerConfig) -> BTreeSet<&str> {
    server
        .tools
        .keys()
        .chain(server.resource_rules.iter().flat_map(|r| &r.tools))
        .map(String::as_str)
        .collect()
}

fn position(alias: &str, prefix: &str) -> Option<(usize, Option<usize>)> {
    let rest = alias.strip_prefix(prefix)?;
    match rest.split_once('.') {
        Some((a, b)) => Some((a.parse().ok()?, Some(b.parse().ok()?))),
        None => Some((rest.parse().ok()?, None)),
    }
}

/// `kind:` then an optional `p`, `x` or `c`, then one number, or two for `p` tools and rules.
fn is_alias(text: &str, kind: &str) -> bool {
    let number = |s: &str| (1..=9).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
    let Some(rest) = text.strip_prefix(kind).and_then(|r| r.strip_prefix(':')) else {
        return false;
    };
    match kind {
        "session" | "task" | "act" => number(rest),
        "tool" | "rule" => match rest.strip_prefix('p') {
            Some(pair) => pair
                .split_once('.')
                .is_some_and(|(a, b)| number(a) && number(b)),
            None => rest.strip_prefix('x').is_some_and(number),
        },
        _ => rest.strip_prefix(['p', 'x']).is_some_and(number),
    }
}

#[derive(Debug, Clone)]
pub struct Trace {
    pub header: Header,
    pub events: Vec<Event>,
    /// Names behind the aliases, held only in memory while a local audit log is analysed.
    pub aliases: Aliases,
}

impl Trace {
    /// Parse a redacted JSONL trace. Errors name a line, never its content.
    pub fn parse(text: &str, baseline: &Config) -> Result<Self> {
        let mut lines = text.lines();
        let first = lines.next().unwrap_or_default();
        let version = serde_json::from_str::<Value>(first)
            .ok()
            .and_then(|v| v.get("replay_schema_version").cloned());
        if version != Some(Value::from(REPLAY_SCHEMA_VERSION)) {
            return Err(replay_error(format!(
                "unsupported replay_schema_version; this version reads only {REPLAY_SCHEMA_VERSION}"
            )));
        }
        let header: Header = serde_json::from_str(first)
            .map_err(|_| replay_error("line 1 is not a valid version 1 header"))?;
        let mut events: Vec<Event> = Vec::new();
        for (i, line) in lines.enumerate() {
            let event: Event = serde_json::from_str(line)
                .map_err(|_| replay_error(format!("line {} is not a version 1 event", i + 2)))?;
            events.push(event);
        }
        let mut aliases = Aliases::new(baseline, 'c');
        aliases.usable = header.alias_policy_sha256 == Some(baseline.decision_policy_sha256()?);
        let trace = Self {
            header,
            events,
            aliases,
        };
        trace.validate()?;
        Ok(trace)
    }

    fn validate(&self) -> Result<()> {
        let h = &self.header;
        let hash_ok =
            |hash: &Option<String>| hash.iter().all(|h| validate_raw_sha256_hex(h).is_ok());
        let family_ok = |f: &Fixture| {
            f.family.len() == 2
                && f.family.starts_with('F')
                && f.family.ends_with(|c: char| ('1'..='8').contains(&c))
        };
        if !hash_ok(&h.alias_policy_sha256) || !h.fixture.iter().all(family_ok) {
            return Err(replay_error("line 1 has an invalid header value"));
        }
        if h.records != self.events.len() as u64 {
            return Err(replay_error(format!(
                "the header promises {} events but {} are present",
                h.records,
                self.events.len()
            )));
        }

        let one_of = |v: &Option<String>, set: &[&str]| v.iter().all(|v| set.contains(&v.as_str()));
        let alias = |v: &Option<String>, kind: &str| v.iter().all(|v| is_alias(v, kind));
        let mut last = None;
        let mut started = BTreeSet::new();
        let mut seen: BTreeMap<u64, (&str, &Body)> = BTreeMap::new();
        for (i, e) in self.events.iter().enumerate() {
            let fail =
                |what: &str| Err(replay_error(format!("event on line {} has {what}", i + 2)));
            if last.is_some_and(|l| e.seq <= l) {
                return fail("a sequence number out of order; traces are never re-sorted");
            }
            last = Some(e.seq);
            if !is_alias(&e.session, "session") || !alias(&e.task, "task") {
                return fail("an invalid session or task alias");
            }
            // A reference must point back to the right kind of event in the same session.
            let refers = |seq: u64, want: fn(&Body) -> bool| {
                seen.get(&seq)
                    .is_some_and(|(s, b)| *s == e.session && want(b))
            };
            let ok = match &e.event {
                Body::SessionStart {
                    policy_sha256,
                    evaluator_version,
                } => {
                    if !started.insert(e.session.as_str()) {
                        return fail("a second start for the same session");
                    }
                    hash_ok(policy_sha256)
                        && one_of(evaluator_version, &[EVALUATOR_VERSION, UNRECOGNIZED])
                }
                Body::Source(s) => {
                    alias(&s.host, "host")
                        && alias(&s.server, "srv")
                        && alias(&s.tool, "tool")
                        && alias(&s.rule, "rule")
                        && one_of(&s.method, &HTTP_METHODS)
                        && (s.hook_call.is_none() || s.channel == Channel::VendorHook)
                }
                Body::TaintMark { source_seq, .. } => source_seq
                    .iter()
                    .all(|seq| refers(*seq, |b| matches!(b, Body::Source(_)))),
                Body::TaintClear { action, .. } => alias(action, "act"),
                Body::SinkProposal(p) => {
                    alias(&p.host, "host")
                        && alias(&p.server, "srv")
                        && alias(&p.tool, "tool")
                        && alias(&p.action, "act")
                        && one_of(&p.command, &SHELL_COMMANDS)
                        && one_of(&p.method, &HTTP_METHODS)
                        && p.recorded
                            .rule
                            .iter()
                            .all(|r| r == UNRECOGNIZED || RULE_IDS.contains(&r.as_str()))
                }
                Body::Duplicate { of, .. } => refers(*of, |b| {
                    matches!(b, Body::Source(_) | Body::SinkProposal(_))
                }),
                Body::SessionEnd
                | Body::SessionInterrupted
                | Body::NonDecision
                | Body::Gap { .. } => true,
            };
            if !ok {
                return fail("a value outside the version 1 schema");
            }
            seen.insert(e.seq, (&e.session, &e.event));
        }
        Ok(())
    }

    /// The JSONL form accepted by [`Trace::parse`].
    pub fn to_jsonl(&self) -> Result<String> {
        let mut out = canonical(&self.header)?;
        out.push('\n');
        for event in &self.events {
            out.push_str(&canonical(event)?);
            out.push('\n');
        }
        Ok(out)
    }
}

fn canonical<T: Serialize>(value: &T) -> Result<String> {
    let value = serde_json::to_value(value)
        .map_err(|_| replay_error("could not encode the redacted trace"))?;
    canonical_json_string(&value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_alias_shapes_are_accepted() {
        for (text, kind) in [
            ("host:p0", "host"),
            ("host:x12", "host"),
            ("tool:p0.3", "tool"),
            ("rule:x1", "rule"),
            ("session:4", "session"),
        ] {
            assert!(is_alias(text, kind), "{text}");
        }
        for (text, kind) in [
            ("host:example.test", "host"),
            ("host:p", "host"),
            ("host:c0", "host"),
            ("srv:p0", "host"),
            ("tool:p3", "tool"),
            ("tool:p0.1.2", "tool"),
            ("session:x1", "session"),
            ("act:1\u{1b}[31m", "act"),
        ] {
            assert!(!is_alias(text, kind), "{text}");
        }
    }

    #[test]
    fn aliases_number_policy_names_and_read_back_only_with_that_policy() {
        let cfg = Config::from_yaml_str(&Config::starter_codex_yaml()).unwrap();
        let known = cfg.egress.llm_hosts[0].clone();
        let mut aliases = Aliases::new(&cfg, 'x');
        let p = aliases.host(&known, true);
        let x = aliases.host("fictional.example.test", true);
        assert!(p.starts_with("host:p") && x == "host:x0");
        assert_eq!(aliases.host("fictional.example.test", true), x);
        assert_eq!(aliases.host_name(&p), Some(known.as_str()));
        assert_eq!(aliases.host_name(&x), Some("fictional.example.test"));
        assert_eq!(Aliases::new(&cfg, 'c').host_name(&x), None);
        aliases.usable = false;
        assert_eq!(aliases.host_name(&p), None);
    }
}
