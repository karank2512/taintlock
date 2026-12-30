//! EXPERIMENTAL offline decision replay: would another policy have decided differently?
//!
//! Reads one trace and one or two policy files and applies the runtime's own pure evaluator
//! (`taint::evaluate_sink_policy`). It never runs a command, contacts a host, asks for approval
//! or changes an input. The recorded policy must first reproduce the recorded verdicts; only
//! then is a candidate policy compared, and only as far as the recorded events still apply.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write as _};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use clap::Args;
use serde::Serialize;
use serde_json::{json, Map, Value};

use crate::audit::AuditSurface;
use crate::config::{
    Config, McpResourceRule, McpServerConfig, TaintSinkAction, TaintSinkClass, TaintSourceClass,
};
use crate::error::{Result, TaintLockError};
use crate::hook_policy::classify_mcp_pretool;
use crate::lockfile::canonical_json_string;
use crate::provenance::{classify_resource_read, classify_tool_read, READ_INTENT_LABEL};
use crate::taint::{evaluate_sink_policy, SinkKind, SinkPolicyView, TaintFlags, EVALUATOR_VERSION};

mod impact;
mod import;
pub mod schema;

use impact::{Impact, Settled};
use schema::*;

pub const LABEL: &str =
    "EXPERIMENTAL OFFLINE ANALYSIS (read-only; nothing was executed, sent or approved)";
pub const HYPOTHETICAL: &str = "HYPOTHETICAL_FIXED_TRACE";
/// The recorded policy did not reproduce a verdict, so a comparison is refused.
pub const EXIT_NOT_FAITHFUL: u8 = 3;
/// No recorded decision carries enough evidence to compare.
pub const EXIT_NO_EVIDENCE: u8 = 4;

const ALREADY_EXISTS: &str = "the export file already exists; nothing was overwritten";
const MAX_TRACE_BYTES: u64 = 64 * 1024 * 1024;
/// Reads listed per decision; the total is always given.
const MAX_EVIDENCE: usize = 8;
const LIMITATIONS: [&str; 4] = [
    "Only recorded decisions are covered. Direct file reads and traffic outside TaintLock are not in the trace.",
    "Only the decision policy is compared: sink actions, trusted and LLM hosts, and MCP source and sink classes. Egress, secret and sandbox settings are not.",
    "Approvals and effects are shown as recorded. They are never predicted.",
    "The counts say which policy verdicts change on these recorded events, not what people or agents would have done next.",
];

pub(crate) fn replay_error(what: impl std::fmt::Display) -> TaintLockError {
    TaintLockError::CliUsage(format!("replay: {what}"))
}

#[derive(Debug, Args)]
pub struct ReplayArgs {
    /// A TaintLock audit log, or a redacted `replay_schema_version: 1` JSONL trace.
    #[arg(long)]
    pub trace: PathBuf,
    /// Only check whether this recorded policy reproduces the recorded verdicts.
    #[arg(
        long,
        required_unless_present = "baseline_policy",
        conflicts_with_all = ["baseline_policy", "candidate_policy"]
    )]
    pub policy: Option<PathBuf>,
    /// The policy the trace was recorded with.
    #[arg(long, requires = "candidate_policy")]
    pub baseline_policy: Option<PathBuf>,
    /// The policy to compare with it.
    #[arg(long, requires = "baseline_policy")]
    pub candidate_policy: Option<PathBuf>,
    /// Print canonical JSON.
    #[arg(long)]
    pub json: bool,
    /// Write a redacted JSON bundle (events, policies, results) to a new file outside the
    /// directory that holds the trace.
    #[arg(long)]
    pub export_redacted: Option<PathBuf>,
    /// Write only the redacted JSONL trace to a new file outside the directory that holds the
    /// trace.
    #[arg(long)]
    pub export_trace: Option<PathBuf>,
}

pub fn handle_replay(args: ReplayArgs) -> Result<u8> {
    // Both destinations are settled before anything is read or written.
    let exports: Vec<&Path> = [&args.export_trace, &args.export_redacted]
        .into_iter()
        .filter_map(|path| path.as_deref())
        .collect();
    check_exports(&args.trace, &exports)?;

    let baseline_path = args.policy.as_ref().or(args.baseline_policy.as_ref());
    let baseline = Config::from_file(
        baseline_path.ok_or_else(|| replay_error("--policy or --baseline-policy is required"))?,
    )?;
    let candidate = args
        .candidate_policy
        .as_deref()
        .map(Config::from_file)
        .transpose()?;

    let trace = load_trace(&read_input(&args.trace)?, &baseline)?;
    let (report, code) = analyze(&trace, &baseline, candidate.as_ref())?;

    if let Some(path) = &args.export_trace {
        write_new(path, &trace.to_jsonl()?)?;
    }
    if let Some(path) = &args.export_redacted {
        let mut bundle = report.clone();
        bundle["events"] = to_value(&trace.events)?;
        write_new(path, &(canonical_json_string(&bundle)? + "\n"))?;
    }
    let output = if args.json {
        canonical_json_string(&report)? + "\n"
    } else {
        render(&report)
    };
    std::io::stdout()
        .lock()
        .write_all(output.as_bytes())
        .map_err(TaintLockError::io_no_path)?;
    Ok(code)
}

/// Refuse a destination that exists, that lies anywhere below the trace's directory, or that both
/// exports share. Symbolic links and `..` are resolved first, so another spelling does not help.
fn check_exports(trace: &Path, exports: &[&Path]) -> Result<()> {
    if exports.is_empty() {
        return Ok(());
    }
    let missing = |_| replay_error("could not open the trace");
    let real = trace.canonicalize().map_err(missing)?;
    // A linked trace has two directories: the link's and the file's.
    let mut inputs = vec![parent_dir(trace).canonicalize().map_err(missing)?];
    inputs.push(if real.is_dir() {
        real
    } else {
        parent_dir(&real).to_path_buf()
    });

    let mut resolved: Vec<PathBuf> = Vec::new();
    for path in exports {
        if path.symlink_metadata().is_ok() {
            return Err(replay_error(ALREADY_EXISTS));
        }
        let path = resolve_new(path)?;
        if inputs.iter().any(|dir| path.starts_with(dir)) {
            return Err(replay_error(
                "an export cannot be written inside the directory that holds the trace; nothing was written",
            ));
        }
        if !parent_dir(&path).is_dir() {
            return Err(replay_error(
                "the export directory does not exist; nothing was written",
            ));
        }
        if resolved.contains(&path) {
            return Err(replay_error(
                "the two exports need different files; nothing was written",
            ));
        }
        resolved.push(path);
    }
    Ok(())
}

fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if dir.as_os_str().is_empty() => Path::new("."),
        Some(dir) => dir,
        None => path,
    }
}

/// The real path of a file that does not exist yet: its deepest existing ancestor, resolved, and
/// the remaining names.
fn resolve_new(path: &Path) -> Result<PathBuf> {
    let unresolved = || replay_error("could not resolve the export path; nothing was written");
    let mut names = Vec::new();
    let mut at = path;
    loop {
        if let Ok(mut real) = at.canonicalize() {
            real.extend(names.iter().rev());
            return Ok(real);
        }
        // Something is there but does not resolve, such as a dangling link.
        if at.symlink_metadata().is_ok() {
            return Err(unresolved());
        }
        // `None` for `..`, whose meaning depends on a directory that does not exist.
        names.push(at.file_name().ok_or_else(unresolved)?);
        at = parent_dir(at);
    }
}

/// Read the whole input once, so every step sees the same bytes.
fn read_input(path: &Path) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| replay_error("could not open the trace"))?;
    let unreadable = |_| replay_error("could not read the trace");
    if !file.metadata().map_err(unreadable)?.is_file() {
        return Err(replay_error("the trace is not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_TRACE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    if bytes.len() as u64 > MAX_TRACE_BYTES {
        return Err(replay_error("the trace is larger than 64 MiB"));
    }
    Ok(bytes)
}

/// The only write replay performs. An existing file, including an input, is never replaced.
fn write_new(path: &Path, content: &str) -> Result<()> {
    let created: std::io::Result<File> = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path);
    created
        .and_then(|mut f| f.write_all(content.as_bytes()))
        .map_err(|err| match err.kind() {
            std::io::ErrorKind::AlreadyExists => replay_error(ALREADY_EXISTS),
            _ => replay_error("could not write the export file"),
        })
}

/// Load an audit log or a redacted trace. `baseline` numbers and resolves the aliases.
pub fn load_trace(bytes: &[u8], baseline: &Config) -> Result<Trace> {
    let first = bytes.split(|b| *b == b'\n').next().unwrap_or_default();
    let is_trace = serde_json::from_slice::<Value>(first)
        .is_ok_and(|v| v.get("replay_schema_version").is_some());
    if is_trace {
        let text =
            std::str::from_utf8(bytes).map_err(|_| replay_error("the trace is not UTF-8"))?;
        Trace::parse(text, baseline)
    } else {
        import::import_audit(bytes, baseline)
    }
}

fn to_value<T: Serialize>(value: &T) -> Result<Value> {
    serde_json::to_value(value).map_err(|_| replay_error("could not encode the report"))
}

/// The most recent reads behind a decision. A long session would otherwise repeat them all.
fn latest_reads(evidence: &[u64]) -> Vec<String> {
    let skip = evidence.len().saturating_sub(MAX_EVIDENCE);
    evidence[skip..].iter().map(|n| event_ref(*n)).collect()
}

fn event_ref(seq: u64) -> String {
    format!("evt:{seq}")
}

// ---------------------------------------------------------------------------------------------
// Reconstructing session state
// ---------------------------------------------------------------------------------------------

/// One session's evidence, in recorded order.
struct Session<'a> {
    start: Option<(u64, Option<&'a str>, Option<&'a str>)>,
    gap: Option<u64>,
    /// Taint marks and clears by state revision.
    transitions: BTreeMap<u64, &'a Event>,
    /// Two records claim one revision, or a change claims revision 0, the initial state.
    conflict: bool,
    /// Reads that have a taint mark.
    marked: BTreeSet<u64>,
    events: Vec<&'a Event>,
}

/// Labels, and the untrusted reads that raised them since the last clear.
#[derive(Debug, Clone, Default)]
struct State {
    untrusted: bool,
    sensitive: bool,
    evidence: Vec<u64>,
}

impl State {
    fn apply(&mut self, e: &Event) {
        match &e.event {
            Body::TaintMark {
                label: Label::Untrusted,
                source_seq,
                ..
            } => {
                self.untrusted = true;
                self.evidence.push(source_seq.unwrap_or(e.seq));
            }
            Body::TaintMark { .. } => self.sensitive = true,
            Body::TaintClear { .. } => *self = Self::default(),
            _ => {}
        }
    }
}

impl<'a> Session<'a> {
    fn collect(events: &'a [Event]) -> BTreeMap<&'a str, Self> {
        let mut sessions: BTreeMap<&str, Self> = BTreeMap::new();
        for e in events {
            let s = sessions.entry(&e.session).or_insert_with(|| Self {
                start: None,
                gap: None,
                transitions: BTreeMap::new(),
                conflict: false,
                marked: BTreeSet::new(),
                events: Vec::new(),
            });
            s.events.push(e);
            if let Body::TaintMark {
                label: Label::Untrusted,
                source_seq,
                ..
            } = &e.event
            {
                s.marked.extend(source_seq);
            }
            match &e.event {
                Body::SessionStart {
                    policy_sha256,
                    evaluator_version,
                } => {
                    s.start = Some((
                        e.seq,
                        policy_sha256.as_deref(),
                        evaluator_version.as_deref(),
                    ))
                }
                Body::Gap { .. } => s.gap = s.gap.or(Some(e.seq)),
                Body::TaintMark {
                    state_seq: Some(n), ..
                }
                | Body::TaintClear {
                    state_seq: Some(n), ..
                } => s.conflict |= *n == 0 || s.transitions.insert(*n, e).is_some(),
                _ => {}
            }
        }
        sessions
    }

    /// State at a revision, or `None` unless every earlier change was recorded exactly once.
    /// Records of different components can be written out of order; revisions cannot.
    fn state_at(&self, revision: u64) -> Option<State> {
        let changes = self.transitions.range(..=revision);
        if self.conflict || changes.clone().count() as u64 != revision {
            return None;
        }
        let mut state = State::default();
        changes.for_each(|(_, e)| state.apply(e));
        Some(state)
    }

    /// Best guess from record order, for older records without revisions.
    fn state_before(&self, seq: u64) -> State {
        let mut state = State::default();
        self.events
            .iter()
            .take_while(|e| e.seq < seq)
            .for_each(|e| state.apply(e));
        state
    }

    fn revision_before(&self, seq: u64) -> u64 {
        self.transitions
            .iter()
            .filter(|(_, e)| e.seq < seq)
            .map(|(n, _)| *n)
            .max()
            .unwrap_or(0)
    }
}

// ---------------------------------------------------------------------------------------------
// Applying one policy to recorded facts
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Decision {
    verdict: Verdict,
    rule: &'static str,
}

impl Decision {
    fn json(self) -> Value {
        json!({"verdict": self.verdict, "rule": self.rule})
    }
}

/// Facts the evaluator needs. `None` means the trace does not settle it.
#[derive(Debug, Clone, Copy)]
struct Facts {
    kind: Option<SinkKind>,
    untrusted: Option<bool>,
    llm_host: Option<bool>,
}

/// A call that left no decision record and that the candidate gates, or may gate.
struct NewlyGated {
    /// `None` if the trace does not settle it. The call may then be allowed as well.
    verdict: Option<Verdict>,
    /// A hook decides before the call and can ask nobody, so it refuses under `prompt` too.
    by_hook: bool,
}

struct Policy<'a> {
    cfg: &'a Config,
    baseline: &'a Config,
    aliases: &'a Aliases,
}

impl Policy<'_> {
    /// The verdict, if every value of the unsettled facts leads to the same one.
    fn decide(&self, facts: Facts) -> Option<Decision> {
        const MEMBER: &str = "llm";
        let llm_hosts = BTreeSet::from([MEMBER.to_string()]);
        let view = SinkPolicyView {
            sink_policy: &self.cfg.taint.on_untrusted_read,
            llm_hosts: &llm_hosts,
        };
        let any_kind = [
            SinkKind::Local,
            SinkKind::McpExternalWrite,
            SinkKind::McpExec,
        ];
        let kinds = facts.kind.map_or(any_kind.to_vec(), |k| vec![k]);
        let either = |v: Option<bool>| v.map_or(vec![false, true], |v| vec![v]);
        let mut found: Option<Decision> = None;
        for kind in kinds {
            for untrusted_read in either(facts.untrusted) {
                for llm in either(facts.llm_host) {
                    let flags = TaintFlags {
                        untrusted_read,
                        sensitive_read: false,
                    };
                    let target = if llm { MEMBER } else { "" };
                    let d = evaluate_sink_policy(view, flags, kind, target);
                    let d = Decision {
                        verdict: d.verdict.into(),
                        rule: d.rule_id,
                    };
                    match found {
                        Some(f) if f.verdict != d.verdict => return None,
                        Some(_) => {}
                        None => found = Some(d),
                    }
                }
            }
        }
        found
    }

    /// Whether a recorded host is in one of this policy's lists.
    fn lists(&self, host: Option<&String>, lists: &[&[String]]) -> Option<bool> {
        match host.and_then(|h| self.aliases.host_name(h)) {
            Some(name) => Some(lists.iter().any(|l| l.iter().any(|h| h == name))),
            // Unnamed hosts are in none of the baseline's lists, so only an added host matters.
            None => {
                let known = self.aliases.known_hosts();
                let settled = self.aliases.usable
                    && host.is_some()
                    && lists.iter().all(|l| l.iter().all(|h| known.contains(h)));
                settled.then_some(false)
            }
        }
    }

    /// Whether a hook refuses every shell call under this policy.
    fn denies_shell(&self) -> bool {
        self.cfg.taint.on_untrusted_read.shell_network_write == TaintSinkAction::Deny
    }

    fn llm_host(&self, p: &Proposal) -> Option<bool> {
        if p.surface != AuditSurface::Http {
            return Some(false);
        }
        self.lists(p.host.as_ref(), &[&self.cfg.egress.llm_hosts])
    }

    fn server<'c>(&self, cfg: &'c Config, alias: Option<&String>) -> Option<&'c McpServerConfig> {
        let name = self.aliases.server_name(alias?)?;
        cfg.mcp_servers.iter().find(|s| s.name == name)
    }

    /// A tool's name. A tool the baseline does not name stays usable, under a name no policy
    /// can contain, as long as this policy names no additional tools for the server.
    fn tool(&self, server: &McpServerConfig, tool: Option<&String>) -> Option<String> {
        let alias = tool?;
        if let Some(name) = self.aliases.tool_name(alias) {
            return Some(name.to_string());
        }
        let baseline = self
            .baseline
            .mcp_servers
            .iter()
            .find(|s| s.name == server.name)?;
        (self.aliases.usable && tool_names(server).is_subset(&tool_names(baseline)))
            .then(|| format!("\n{alias}"))
    }

    fn sink_kind(&self, server: Option<&String>, tool: Option<&String>) -> Option<SinkKind> {
        let server = self.server(self.cfg, server)?;
        let tool = self.tool(server, tool)?;
        let sink = server
            .tools
            .get(&tool)
            .map_or(server.default_sink, |t| t.sink);
        Some(match sink {
            TaintSinkClass::None | TaintSinkClass::LocalRead => SinkKind::Local,
            TaintSinkClass::ExternalWrite => SinkKind::McpExternalWrite,
            TaintSinkClass::Exec => SinkKind::McpExec,
        })
    }

    /// What this policy makes of a call that `baseline` let through without a decision record.
    /// `state` gives this policy's taint label right before the call.
    fn newly_gates(
        &self,
        baseline: &Policy<'_>,
        s: &Source,
        state: impl Fn() -> Option<bool>,
    ) -> Option<NewlyGated> {
        let by_hook = match s.channel {
            Channel::McpTool => false,
            Channel::VendorHook if s.is_open_mcp_announcement() => true,
            _ => return None,
        };
        let (server, tool) = (s.server.as_ref(), s.tool.as_ref());
        // A hook admits only tools that the policy lists for their server.
        let listed = |policy: &Policy<'_>| {
            let server = policy.server(policy.cfg, server)?;
            let tool = policy.tool(server, tool)?;
            server.tools.contains_key(&tool).then_some(())
        };
        if baseline.sink_kind(server, tool) != Some(SinkKind::Local)
            || (by_hook && listed(baseline).is_none())
        {
            return None;
        }
        if by_hook && listed(self).is_none() {
            return Some(NewlyGated {
                verdict: Some(Verdict::Deny),
                by_hook,
            });
        }
        let kind = self.sink_kind(server, tool);
        if kind == Some(SinkKind::Local) {
            return None;
        }
        // A hook marks an untrusted tool before it decides. The proxy marks the response.
        let own_mark = if by_hook {
            self.classify(s).map(|c| c == TaintSourceClass::Untrusted)
        } else {
            Some(false)
        };
        let untrusted = match (own_mark, state()) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), Some(false)) => return None,
            _ => None,
        };
        let verdict = self.decide(Facts {
            kind,
            untrusted,
            llm_host: Some(false),
        });
        Some(NewlyGated {
            verdict: verdict.map(|d| d.verdict),
            by_hook,
        })
    }

    /// The class this policy gives a recorded read, using the runtime's own classifier.
    fn classify(&self, s: &Source) -> Option<TaintSourceClass> {
        if s.session_policy == Some(false) {
            return None;
        }
        match s.channel {
            Channel::LocalFile => Some(TaintSourceClass::Untrusted),
            // Built-in tools are marked before they run under every policy.
            Channel::VendorHook if s.server.is_none() => Some(TaintSourceClass::Untrusted),
            Channel::VendorHook => {
                let server = self.server(self.cfg, s.server.as_ref())?;
                let tool = self.tool(server, s.tool.as_ref())?;
                Some(classify_mcp_pretool(server, &tool).0.source)
            }
            Channel::Http => {
                let lists: [&[String]; 2] = [
                    &self.cfg.egress.llm_hosts,
                    &self.cfg.taint.trusted_read_hosts,
                ];
                Some(if self.lists(s.host.as_ref(), &lists)? {
                    TaintSourceClass::Trusted
                } else {
                    TaintSourceClass::Untrusted
                })
            }
            Channel::McpTool => {
                let server = self.server(self.cfg, s.server.as_ref())?;
                let tool = self.tool(server, s.tool.as_ref())?;
                let covers = |r: &McpResourceRule| r.tools.contains(&tool);
                if server.resource_rules.iter().any(covers) {
                    self.classify_by_origin(server, s, covers)
                } else {
                    Some(classify_tool_read(server, &tool, &Value::Null).source)
                }
            }
            Channel::McpResource => {
                let server = self.server(self.cfg, s.server.as_ref())?;
                let covers = |r: &McpResourceRule| r.resources_read;
                if server.resource_rules.iter().any(covers) {
                    self.classify_by_origin(server, s, covers)
                } else {
                    Some(classify_resource_read(server, &Value::Null, &Value::Null).source)
                }
            }
        }
    }

    /// The record names the baseline rule that matched, not the origin itself, so the answer is
    /// known only while the same origins are listed.
    fn classify_by_origin(
        &self,
        server: &McpServerConfig,
        s: &Source,
        covers: impl Fn(&McpResourceRule) -> bool,
    ) -> Option<TaintSourceClass> {
        let before = self.server(self.baseline, s.server.as_ref())?;
        let origins = |server: &McpServerConfig| -> BTreeSet<String> {
            let covering = server.resource_rules.iter().filter(|r| covers(r));
            covering.map(|r| r.origin.clone()).collect()
        };
        match s.origin_status? {
            OriginStatus::Missing | OriginStatus::Invalid => {
                return Some(TaintSourceClass::Untrusted)
            }
            _ if origins(server) != origins(before) => return None,
            OriginStatus::Unmatched => return Some(TaintSourceClass::Untrusted),
            OriginStatus::Matched => {}
        }
        let matched = before
            .resource_rules
            .get(self.aliases.rule_index(s.rule.as_ref()?)?)?;
        let class_now = |origin: &str| {
            let rules = &server.resource_rules;
            rules.iter().find(|r| r.origin == origin).map(|r| r.source)
        };
        if class_now(&matched.origin)? == TaintSourceClass::Untrusted {
            return Some(TaintSourceClass::Untrusted);
        }
        // A response can combine origins and only the deciding one is recorded. Trusted is
        // certain only if every origin that may have been combined with it is trusted now.
        let all_trusted = before
            .resource_rules
            .iter()
            .filter(|r| covers(r) && r.origin != matched.origin)
            .filter(|r| {
                s.classification != Some(TaintSourceClass::Trusted)
                    || r.source == TaintSourceClass::Trusted
            })
            .all(|r| class_now(&r.origin) == Some(TaintSourceClass::Trusted));
        all_trusted.then_some(TaintSourceClass::Trusted)
    }

    /// Whether the read taints the session under this policy.
    fn raises(&self, s: &Source) -> Option<bool> {
        if self.classify(s)? == TaintSourceClass::Trusted {
            return Some(false);
        }
        match s.classification {
            // Only GET responses taint, and without the method nobody can say whether this was
            // one. A trusted MCP read says nothing about whether the supervisor could be told, so
            // assume it could.
            Some(TaintSourceClass::Trusted) if s.channel == Channel::Http => {
                s.method.as_deref().map(|m| m == "GET")
            }
            Some(TaintSourceClass::Trusted) => Some(true),
            _ => Some(s.raised_state != Some(false)),
        }
    }

    /// The same for a read that has no mark and whose record does not give its class. Why it did
    /// not taint is unknown, so it cannot count as clean where this policy may see it differently.
    fn raises_unclassified(
        &self,
        s: &Source,
        baseline: &Policy<'_>,
        sources_same: bool,
    ) -> Option<bool> {
        let not_a_get =
            s.channel == Channel::Http && s.method.as_deref().is_some_and(|m| m != "GET");
        if sources_same || not_a_get {
            return Some(false);
        }
        let class = self.classify(s)?;
        (class == TaintSourceClass::Trusted || baseline.classify(s) == Some(class)).then_some(false)
    }
}

// ---------------------------------------------------------------------------------------------
// Faithfulness: does the recorded policy reproduce the recorded verdicts?
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Match,
    Mismatch,
    InsufficientEvidence,
}

struct Checked<'a> {
    event: &'a Event,
    proposal: &'a Proposal,
    outcome: Outcome,
    reason: Option<Reason>,
    replayed: Option<Decision>,
    state: Option<State>,
}

fn check<'a>(
    session: &Session<'_>,
    event: &'a Event,
    proposal: &'a Proposal,
    policy: &Policy<'_>,
    policy_sha256: &str,
) -> Checked<'a> {
    let recorded = &proposal.recorded;
    let configured = proposal
        .server
        .as_ref()
        .and_then(|_| policy.sink_kind(proposal.server.as_ref(), proposal.tool.as_ref()));
    let excluded = proposal.evidence_gap.or(match session.start {
        None => Some(Reason::SessionStartMissing),
        Some((seq, ..)) if seq > event.seq => Some(Reason::SessionStartMissing),
        _ if session.gap.is_some_and(|g| g < event.seq) => Some(Reason::StateUnknownAfterGap),
        Some((_, None, _)) => Some(Reason::PolicyUnknown),
        Some((_, Some(sha), _)) if sha != policy_sha256 => Some(Reason::PolicyHashMismatch),
        Some((_, _, version)) if version != Some(EVALUATOR_VERSION) => {
            Some(Reason::EvaluatorVersionMismatch)
        }
        _ => None,
    });
    let complete = recorded.verdict.is_some()
        && recorded.sink_kind.is_some()
        && recorded.rule.as_deref().is_some_and(|r| r != UNRECOGNIZED);
    let excluded = excluded
        .or((!complete || recorded.state_seq.is_none()).then_some(Reason::IncompleteRecord));
    let exact = recorded.state_seq.and_then(|n| session.state_at(n));
    let excluded = excluded.or(exact.is_none().then_some(Reason::StateUnknownAfterGap));

    let kind = recorded
        .sink_kind
        .or(configured)
        .or(match proposal.surface {
            AuditSurface::Http => Some(SinkKind::ExternalHttpWrite),
            AuditSurface::Shell => Some(SinkKind::ShellNetworkWrite),
            _ => None,
        });
    let guess = excluded.is_some();
    let state = exact.or_else(|| guess.then(|| session.state_before(event.seq)));
    let replayed = policy.decide(Facts {
        kind,
        untrusted: state.as_ref().map(|s| s.untrusted),
        llm_host: policy.llm_host(proposal),
    });
    let kind_agrees = configured.is_none() || configured == recorded.sink_kind;
    let (outcome, reason) = match (excluded, replayed) {
        (Some(reason), _) => (Outcome::InsufficientEvidence, Some(reason)),
        (None, None) => (
            Outcome::InsufficientEvidence,
            Some(Reason::IncompleteRecord),
        ),
        (None, Some(d)) => {
            let same = recorded.verdict == Some(d.verdict)
                && recorded.rule.as_deref() == Some(d.rule)
                && kind_agrees;
            (
                if same {
                    Outcome::Match
                } else {
                    Outcome::Mismatch
                },
                None,
            )
        }
    };
    Checked {
        event,
        proposal,
        outcome,
        reason,
        replayed,
        state,
    }
}

impl Checked<'_> {
    fn json(&self) -> Value {
        let p = self.proposal;
        let seen = p.recorded.verdict.or(p.inferred_verdict);
        // For an excluded decision only: what replay would say, and whether that fits.
        let consistent = (self.outcome == Outcome::InsufficientEvidence)
            .then(|| Some(seen? == self.replayed?.verdict))
            .flatten();
        json!({
            "event_ref": event_ref(self.event.seq),
            "session": self.event.session,
            "task": self.event.task,
            "outcome": self.outcome,
            "reason": self.reason,
            "sink_kind": p.recorded.sink_kind,
            "expected": {"verdict": p.recorded.verdict, "rule": p.recorded.rule},
            "actual": self.replayed.map(Decision::json),
            "inferred_verdict": p.inferred_verdict,
            "consistent_not_exact": consistent,
            "state_seq": p.recorded.state_seq,
            "untrusted_read": self.state.as_ref().map(|s| s.untrusted),
            "sensitive_read": self.state.as_ref().map(|s| s.sensitive),
            "evidence": self.state.as_ref().map_or(Vec::new(), |s| latest_reads(&s.evidence)),
            "evidence_total": self.state.as_ref().map_or(0, |s| s.evidence.len()),
            "after_verdict": {"human": p.human, "effect": p.effect},
        })
    }
}

fn count(events: &[Event], want: fn(&Body) -> bool) -> usize {
    events.iter().filter(|e| want(&e.event)).count()
}

fn fraction(part: usize, whole: usize) -> String {
    if whole == 0 {
        return "0/0".to_string();
    }
    let percent = part as f64 * 100.0 / whole as f64;
    format!("{part}/{whole} ({percent:.1}%)")
}

/// Analyse a trace. Returns the report and the process exit code.
pub fn analyze(
    trace: &Trace,
    baseline: &Config,
    candidate: Option<&Config>,
) -> Result<(Value, u8)> {
    let baseline_sha = baseline.decision_policy_sha256()?;
    let policy = Policy {
        cfg: baseline,
        baseline,
        aliases: &trace.aliases,
    };
    let sessions = Session::collect(&trace.events);
    let mut checked: Vec<Checked> = Vec::new();
    for e in &trace.events {
        if let Body::SinkProposal(p) = &e.event {
            checked.push(check(
                &sessions[e.session.as_str()],
                e,
                p,
                &policy,
                &baseline_sha,
            ));
        }
    }
    let total = |o: Outcome| checked.iter().filter(|c| c.outcome == o).count();
    let (matches, mismatches) = (total(Outcome::Match), total(Outcome::Mismatch));
    let excluded = total(Outcome::InsufficientEvidence);

    // Reads are checked too, because a candidate policy may classify them differently.
    let mut reads = (0usize, 0usize, Vec::new());
    let mut mismatch_seqs: BTreeSet<u64> = checked
        .iter()
        .filter(|c| c.outcome == Outcome::Mismatch)
        .map(|c| c.event.seq)
        .collect();
    for e in &trace.events {
        let Body::Source(s) = &e.event else { continue };
        reads.0 += 1;
        let same_policy = sessions[e.session.as_str()]
            .start
            .is_some_and(|(_, sha, _)| sha == Some(baseline_sha.as_str()));
        if let (true, Some(was), Some(now)) = (same_policy, s.classification, policy.classify(s)) {
            if was == now {
                reads.1 += 1;
            } else {
                mismatch_seqs.insert(e.seq);
                reads.2.push(json!({
                    "event_ref": event_ref(e.seq), "expected": was, "actual": now
                }));
            }
        }
    }
    let read_mismatches = reads.2.len();

    let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
    for reason in checked.iter().filter_map(|c| c.reason) {
        *reasons.entry(name(&reason)).or_default() += 1;
    }
    let mut actions: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for c in &checked {
        if let Some(action) = &c.proposal.action {
            *actions.entry((&c.event.session, action)).or_default() += 1;
        }
    }
    let disagree = mismatches + read_mismatches > 0;
    let status = match (disagree, matches) {
        (true, _) => "mismatch",
        (false, 0) => "insufficient_evidence",
        (false, _) => "faithful",
    };
    let code = match status {
        "mismatch" => EXIT_NOT_FAITHFUL,
        "insufficient_evidence" => EXIT_NO_EVIDENCE,
        _ => 0,
    };
    let duplicates = count(&trace.events, |b| matches!(b, Body::Duplicate { .. }));
    let non_decision = count(&trace.events, |b| matches!(b, Body::NonDecision));
    let gaps = count(&trace.events, |b| matches!(b, Body::Gap { .. }));

    // Aliases for names only the candidate uses are assigned here, for display.
    let mut names = trace.aliases.clone();
    let baseline_view = policy_view(baseline, &mut names)?;
    let mut candidate_view = None;
    let comparison = match candidate {
        None => json!({"status": "not_requested"}),
        // Neither refusal says anything about the candidate.
        Some(_) if disagree => json!({
            "status": "refused",
            "why": "the recorded policy did not reproduce every recorded verdict; inspect the mismatches first",
        }),
        Some(_) if matches == 0 => json!({
            "status": "refused",
            "why": "no recorded decision has enough evidence to compare",
        }),
        Some(cfg) => {
            let view = policy_view(cfg, &mut names)?;
            let candidate = Policy {
                cfg,
                baseline,
                aliases: &trace.aliases,
            };
            // The reader of an export makes the same comparison, so it uses only what is exported.
            let restarted = changed_server_commands(baseline, cfg, &mut names);
            let sources_same = restarted.is_empty()
                && ["llm_hosts", "trusted_read_hosts", "mcp_servers"]
                    .iter()
                    .all(|key| baseline_view[key] == view[key]);
            let mut diff = compare(
                &sessions,
                &checked,
                &policy,
                &baseline_sha,
                &candidate,
                sources_same,
            );
            diff["status"] = json!("compared");
            diff["impact"]["changed_server_commands"] = json!(restarted);
            diff["changed_settings"] = changed_settings(&baseline_view, &view, &diff["decisions"]);
            candidate_view = Some(view);
            diff
        }
    };

    let mut report = json!({
        "report": "taintlock.replay",
        "replay_schema_version": REPLAY_SCHEMA_VERSION,
        "label": LABEL,
        "authority": "none",
        "evaluator_version": EVALUATOR_VERSION,
        "trace": {
            "header": trace.header,
            "records": trace.events.len(),
            "decisions": checked.len(),
            "duplicates": duplicates,
            "without_decision": non_decision,
            "gaps": gaps,
            "source_and_state":
                trace.events.len() - checked.len() - duplicates - non_decision - gaps,
            "sessions": sessions.len(),
        },
        "baseline_policy": baseline_view,
        "candidate_policy": candidate_view,
        "faithfulness": {
            "status": status,
            "coverage": fraction(matches + mismatches, checked.len()),
            "decisions_total": checked.len(),
            "decisions_compared": matches + mismatches,
            "matches": matches,
            "mismatches": mismatches,
            "mismatch_seqs": mismatch_seqs,
            "insufficient_evidence": excluded,
            "excluded_by_reason": reasons,
            "duplicate_holds": checked.iter().filter(|c| c.proposal.duplicate_hold).count(),
            "repeated_proposals": actions.values().map(|n| n - 1).sum::<usize>(),
            "reads": {
                "total": reads.0,
                "matches": reads.1,
                "not_compared": reads.0 - reads.1 - read_mismatches,
                "mismatches": reads.2,
            },
            "decisions": checked.iter().map(Checked::json).collect::<Vec<_>>(),
        },
        "comparison": comparison,
        "limitations": LIMITATIONS,
    });
    let attempted = count(
        &trace.events,
        |b| matches!(b, Body::Source(s) if s.is_announced_call()),
    );
    if attempted > 0 {
        report["faithfulness"]["reads"]["attempted_via_vendor_hook"] = json!(attempted);
    }
    Ok((report, code))
}

// ---------------------------------------------------------------------------------------------
// Comparing two policies over the same recorded events
// ---------------------------------------------------------------------------------------------

/// The candidate's taint label for one point of a session, and the reads behind it.
fn candidate_state(
    session: &Session<'_>,
    raises: &BTreeMap<u64, Option<bool>>,
    unlinked_mark: Option<bool>,
    revision: u64,
    before_seq: u64,
) -> (Option<bool>, Vec<u64>) {
    let changes = || session.transitions.range(..=revision);
    let clear = changes()
        .filter(|(_, e)| matches!(e.event, Body::TaintClear { .. }))
        .next_back();
    let (cleared_at, cleared_seq) = clear.map_or((0, None), |(n, e)| (*n, Some(e.seq)));
    let mut found: Vec<(u64, Option<bool>)> = Vec::new();
    for (_, e) in changes().filter(|(n, _)| **n > cleared_at) {
        if let Body::TaintMark {
            label: Label::Untrusted,
            source_seq,
            ..
        } = &e.event
        {
            found.push(match source_seq {
                Some(seq) => (*seq, raises.get(seq).copied().flatten()),
                None => (e.seq, unlinked_mark),
            });
        }
    }
    // Reads that were trusted when recorded have no mark, so only record order places them. The
    // same goes for a read without a recorded class: leaving it out would call it trusted.
    let earlier = session.events.partition_point(|e| e.seq < before_seq);
    for e in &session.events[..earlier] {
        if let Body::Source(s) = &e.event {
            if s.classification != Some(TaintSourceClass::Untrusted)
                && cleared_seq.is_none_or(|c| e.seq > c)
                && !session.marked.contains(&e.seq)
            {
                found.push((e.seq, raises.get(&e.seq).copied().flatten()));
            }
        }
    }
    found.retain(|(_, raised)| *raised != Some(false));
    found.sort_unstable_by_key(|(seq, _)| *seq);
    let label = if found.iter().any(|(_, raised)| *raised == Some(true)) {
        Some(true)
    } else if found.is_empty() {
        Some(false)
    } else {
        None
    };
    (label, found.into_iter().map(|(seq, _)| seq).collect())
}

/// Compare the candidate up to each session's first changed decision, or up to the first recorded
/// call that the baseline let through without one and the candidate would gate. If the trace does not
/// settle whether it would, the evidence ends there too, but no divergence is claimed.
///
/// That decision is the last firm one. If the candidate changes it, the action may or may not have
/// run, and a person asked under one policy was not asked, or was asked something else, under the
/// other. No recorded human outcome (approved, not approved, or held because no review was
/// available) settles what would have followed, so the rest of the session is unknown.
/// `hypothetical` counts evaluations past a divergence. This version makes none, so it is 0.
///
/// `sources_same`: hosts and MCP servers are the same, also in what an export leaves out.
fn compare(
    sessions: &BTreeMap<&str, Session<'_>>,
    checked: &[Checked<'_>],
    baseline: &Policy<'_>,
    baseline_sha256: &str,
    candidate: &Policy<'_>,
    sources_same: bool,
) -> Value {
    let mut rows: Vec<(u64, Value)> = Vec::new();
    let mut divergences: Vec<(u64, Value)> = Vec::new();
    let mut unrecorded: Vec<(u64, Value)> = Vec::new();
    let mut undetermined: Vec<(u64, Value)> = Vec::new();
    let mut read_rows: Vec<(u64, Value)> = Vec::new();
    let mut tally: BTreeMap<&str, usize> = ["changed", "unchanged", "hypothetical", "unknown"]
        .map(|k| (k, 0))
        .into();
    let mut transitions: BTreeMap<String, usize> = BTreeMap::new();
    let mut unknown_reasons: BTreeMap<String, usize> = BTreeMap::new();
    // Per verdict: (baseline, candidate), firm decisions only.
    let mut verdicts = [(0i64, 0i64); 3];
    let mut impact = Impact::default();
    // A mark with no linked read cannot be reclassified by a changed source setting.
    let unlinked_mark = sources_same.then_some(true);
    // Under `deny` a hook refuses each shell call at its own mark, also in a clean session. Any
    // other rule lets it run and leaves no decision.
    let shell_newly_denied = candidate.denies_shell() && !baseline.denies_shell();
    let by_seq: BTreeMap<u64, &Checked> = checked.iter().map(|c| (c.event.seq, c)).collect();

    for (id, session) in sessions {
        let mut raises = BTreeMap::new();
        for e in &session.events {
            if let Body::Source(s) = &e.event {
                let raised = if s.classification.is_none() && !session.marked.contains(&e.seq) {
                    candidate.raises_unclassified(s, baseline, sources_same)
                } else {
                    candidate.raises(s)
                };
                raises.insert(e.seq, raised);
                read_rows.push((
                    e.seq,
                    json!({
                        "event_ref": event_ref(e.seq),
                        "baseline_class": s.classification,
                        "candidate_class": candidate.classify(s),
                        "candidate_raises": raised,
                    }),
                ));
            }
        }
        // Every decision of a session with another policy is unknown already.
        let same_policy = session
            .start
            .is_some_and(|(_, sha, _)| sha == Some(baseline_sha256));
        let shell_newly_denied = shell_newly_denied && same_policy;
        // Why the recorded events stopped applying, once they have.
        let mut truncated: Option<Reason> = None;
        for e in &session.events {
            if let Body::Source(s) = &e.event {
                if truncated.is_some() {
                    continue;
                }
                let shell = if shell_newly_denied {
                    s.is_open_shell_call()
                } else {
                    Some(false)
                };
                // A tool the baseline did not gate leaves no decision record. If the candidate
                // gates it, the recorded read shows a call it would have stopped.
                let gated = match shell {
                    None => Err(Reason::HookCallNotRecorded),
                    Some(true) => Ok(Some(NewlyGated {
                        verdict: Some(Verdict::Deny),
                        by_hook: true,
                    })),
                    // Hooks admit by policy, so another policy says nothing about this call.
                    Some(false) if s.channel == Channel::VendorHook && !same_policy => Ok(None),
                    Some(false) => Ok(candidate.newly_gates(baseline, s, || {
                        let revision = session.revision_before(e.seq);
                        candidate_state(session, &raises, unlinked_mark, revision, e.seq).0
                    })),
                };
                if let Ok(Some(call)) = &gated {
                    impact.gated_call(e.seq, call);
                }
                let unsettled = match gated {
                    Ok(None) => continue,
                    Ok(Some(call)) if call.verdict.is_some() => None,
                    Ok(Some(_)) => Some(Reason::PossiblyGatedCall),
                    Err(why) => Some(why),
                };
                if let Some(why) = unsettled {
                    undetermined.push((
                        e.seq,
                        json!({"event_ref": event_ref(e.seq), "session": id, "reason": why}),
                    ));
                } else {
                    let row = json!({
                        "event_ref": event_ref(e.seq), "session": id,
                        "kind": "unrecorded_sink_call",
                    });
                    unrecorded.push((e.seq, row.clone()));
                    divergences.push((e.seq, row));
                }
                truncated = Some(unsettled.unwrap_or(Reason::DependentOnDivergentPath));
                continue;
            }
            let Some(c) = by_seq.get(&e.seq) else {
                continue;
            };
            let p = c.proposal;
            let basis = if truncated.is_some() {
                "truncated"
            } else {
                "recorded_prefix"
            };
            let known = match (truncated, c.outcome, c.replayed) {
                (Some(why), ..) => Err(why),
                (None, Outcome::Match, Some(d)) => Ok(d),
                _ => Err(c.reason.unwrap_or(Reason::IncompleteRecord)),
            };
            let mut row = json!({
                "event_ref": event_ref(e.seq), "session": id, "task": e.task, "basis": basis,
            });
            let result = known.and_then(|was| {
                let (untrusted, evidence) = candidate_state(
                    session,
                    &raises,
                    unlinked_mark,
                    p.recorded.state_seq.unwrap_or(0),
                    e.seq,
                );
                let facts = Facts {
                    kind: match &p.server {
                        Some(_) => candidate.sink_kind(p.server.as_ref(), p.tool.as_ref()),
                        None => p.recorded.sink_kind,
                    },
                    untrusted,
                    llm_host: candidate.llm_host(p),
                };
                row["candidate_input"] = json!({
                    "sink_kind": facts.kind,
                    "untrusted_read": facts.untrusted,
                    "llm_host": facts.llm_host,
                    "evidence": latest_reads(&evidence),
                    "evidence_total": evidence.len(),
                });
                row["baseline"] = was.json();
                let now = candidate
                    .decide(facts)
                    .ok_or(Reason::CandidateInputNotRecorded)?;
                row["candidate"] = now.json();
                Ok((was, now, facts, evidence))
            });
            let status = match result {
                Err(why) => {
                    row["reason"] = json!(why);
                    *unknown_reasons.entry(name(&why)).or_default() += 1;
                    impact.unknown(why);
                    // A call the supervisor never answered is refused under any policy.
                    if why != Reason::NotAPolicyDecision {
                        truncated = truncated.or(Some(Reason::DependentOnUnknownDecision));
                    }
                    "unknown"
                }
                Ok((was, now, facts, evidence)) => {
                    verdicts[was.verdict as usize].0 += 1;
                    verdicts[now.verdict as usize].1 += 1;
                    let changed = was.verdict != now.verdict;
                    if changed {
                        row["settings"] = json!(settings_behind(session, c, facts, &evidence));
                    }
                    let settled = Settled {
                        was,
                        now,
                        facts,
                        reads: &evidence,
                        raises: &raises,
                    };
                    let policies = (baseline.cfg, candidate.cfg);
                    impact.settled(session, c, &settled, policies);
                    if !changed {
                        "unchanged"
                    } else {
                        let change = format!("{}->{}", name(&was.verdict), name(&now.verdict));
                        *transitions.entry(change.clone()).or_default() += 1;
                        divergences.push((
                            e.seq,
                            json!({
                                "event_ref": event_ref(e.seq), "session": id,
                                "kind": "decision", "change": change, "basis": basis,
                            }),
                        ));
                        truncated = Some(Reason::DependentOnDivergentPath);
                        "changed"
                    }
                }
            };
            row["status"] = json!(status);
            *tally.entry(status).or_default() += 1;
            rows.push((e.seq, row));
        }
    }

    let mut firm = Map::new();
    for (label, v) in [
        ("permitted", Verdict::Allow),
        ("review_required", Verdict::Prompt),
        ("refused", Verdict::Deny),
    ] {
        let (was, now) = verdicts[v as usize];
        firm.insert(
            label.to_string(),
            json!({"baseline": was, "candidate": now, "delta": now - was}),
        );
    }
    let sorted = |mut rows: Vec<(u64, Value)>| -> Vec<Value> {
        rows.sort_by_key(|(seq, _)| *seq);
        rows.into_iter().map(|(_, row)| row).collect()
    };
    let divergences = sorted(divergences);
    let mut out = json!({
        "estimate_label": HYPOTHETICAL,
        "first_divergence": divergences.first(),
        "first_divergence_by_session": divergences,
        "decisions_total": rows.len(),
        "counts": tally,
        "changes": transitions,
        "unknown_by_reason": unknown_reasons,
        "verdicts": {"recorded_prefix": firm},
        "impact": impact.json(),
        "unrecorded_sink_calls": sorted(unrecorded),
        "reads": sorted(read_rows),
        "decisions": sorted(rows),
    });
    if !undetermined.is_empty() {
        out["undetermined_calls"] = json!(sorted(undetermined));
    }
    out
}

/// Prefixes of the settings that can explain a changed verdict.
fn settings_behind(
    session: &Session<'_>,
    was: &Checked<'_>,
    now: Facts,
    reads_now: &[u64],
) -> Vec<String> {
    let p = was.proposal;
    let mut out = BTreeSet::new();
    for kind in [p.recorded.sink_kind, now.kind].into_iter().flatten() {
        let key = match kind {
            SinkKind::Local => continue,
            SinkKind::ExternalHttpWrite => "external_write",
            SinkKind::McpExternalWrite => "mcp_external_write",
            SinkKind::McpExec => "mcp_exec",
            SinkKind::ShellNetworkWrite => "shell_network_write",
        };
        out.insert(format!("taint.on_untrusted_read.{key}"));
    }
    let was_llm = was.replayed.is_some_and(|d| d.rule == "tier0_llm_host");
    if p.host.is_some() && now.llm_host != Some(was_llm) {
        out.insert("egress.llm_hosts".to_string());
    }
    if let (Some(server), true) = (&p.server, p.recorded.sink_kind != now.kind) {
        out.insert(format!("mcp_servers.{server}."));
    }
    let reads_then = was.state.as_ref().map_or(&[][..], |s| &s.evidence);
    if reads_then.is_empty() == (now.untrusted != Some(false)) {
        let (then, now) = (
            BTreeSet::from_iter(reads_then),
            BTreeSet::from_iter(reads_now),
        );
        let changed_reads: BTreeSet<&u64> = then.symmetric_difference(&now).copied().collect();
        for e in &session.events {
            if let (Body::Source(s), true) = (&e.event, changed_reads.contains(&e.seq)) {
                match &s.server {
                    Some(server) => {
                        out.insert(format!("mcp_servers.{server}."));
                    }
                    None => {
                        out.insert("taint.trusted_read_hosts".to_string());
                        out.insert("egress.llm_hosts".to_string());
                    }
                }
            }
        }
    }
    out.into_iter().collect()
}

/// The decision-relevant policy with every name replaced by its alias.
fn policy_view(cfg: &Config, names: &mut Aliases) -> Result<Value> {
    let mut hosts = |list: &[String]| {
        let mut out: Vec<String> = list.iter().map(|h| names.host(h, true)).collect();
        out.sort();
        out
    };
    let (llm_hosts, trusted) = (
        hosts(&cfg.egress.llm_hosts),
        hosts(&cfg.taint.trusted_read_hosts),
    );
    let mut servers = Map::new();
    for s in &cfg.mcp_servers {
        let mut tools = Map::new();
        for (tool, policy) in &s.tools {
            tools.insert(names.tool(&s.name, tool, true), json!(policy));
        }
        let mut rules = Map::new();
        for (i, r) in s.resource_rules.iter().enumerate() {
            let mut covered: Vec<String> = r
                .tools
                .iter()
                .map(|t| names.tool(&s.name, t, true))
                .collect();
            covered.sort();
            // The origin gets an alias too, so moving a rule elsewhere is visible.
            let origin = names.fresh_alias("origin", &r.origin);
            rules.insert(
                names.rule(&s.name, &r.id, true),
                json!({
                    "order": i, "source": r.source, "origin": origin, "tools": covered,
                    "resources_read": r.resources_read,
                }),
            );
        }
        servers.insert(
            names.server(&s.name, true),
            json!({
                "default_source": s.default_source, "default_sink": s.default_sink,
                "tools": tools, "resource_rules": rules,
            }),
        );
    }
    Ok(json!({
        "policy_sha256": cfg.decision_policy_sha256()?,
        "on_untrusted_read": cfg.taint.on_untrusted_read,
        "llm_hosts": llm_hosts,
        "trusted_read_hosts": trusted,
        "mcp_servers": servers,
    }))
}

/// The servers of both policies whose command differs. An export does not contain any command, but
/// another one may start another server, so the export says where they differ.
fn changed_server_commands(
    baseline: &Config,
    candidate: &Config,
    names: &mut Aliases,
) -> Vec<String> {
    let changed = |was: &&McpServerConfig| {
        let mut servers = candidate.mcp_servers.iter();
        servers.any(|now| now.name == was.name && now.command != was.command)
    };
    let changed = baseline.mcp_servers.iter().filter(changed);
    changed.map(|s| names.server(&s.name, true)).collect()
}

/// Every setting that differs, with the changed decisions it can explain.
fn changed_settings(baseline: &Value, candidate: &Value, decisions: &Value) -> Value {
    fn leaves(at: String, v: &Value, out: &mut BTreeMap<String, Value>) {
        match v.as_object() {
            Some(map) if !map.is_empty() => {
                for (key, v) in map {
                    leaves(format!("{at}.{key}"), v, out);
                }
            }
            _ => {
                out.insert(at, v.clone());
            }
        }
    }
    let flat = |view: &Value| {
        let mut out = BTreeMap::new();
        for (section, key) in [
            ("taint.on_untrusted_read", "on_untrusted_read"),
            ("egress.llm_hosts", "llm_hosts"),
            ("taint.trusted_read_hosts", "trusted_read_hosts"),
            ("mcp_servers", "mcp_servers"),
        ] {
            if let Some(v) = view.get(key) {
                leaves(section.to_string(), v, &mut out);
            }
        }
        // An empty table is not a setting.
        out.retain(|_, v| !v.as_object().is_some_and(Map::is_empty));
        out
    };
    let (was, now) = (flat(baseline), flat(candidate));
    let keys: BTreeSet<&String> = was.keys().chain(now.keys()).collect();
    let changed = keys
        .into_iter()
        .filter(|key| was.get(*key) != now.get(*key))
        .map(|key| {
            let supports = |row: &&Value| {
                row["settings"].as_array().is_some_and(|settings| {
                    settings
                        .iter()
                        .filter_map(Value::as_str)
                        .any(|s| key == s || (s.ends_with('.') && key.starts_with(s)))
                })
            };
            let events: Vec<&Value> = decisions
                .as_array()
                .into_iter()
                .flatten()
                .filter(supports)
                .map(|row| &row["event_ref"])
                .collect();
            json!({
                "setting": key, "baseline": was.get(key), "candidate": now.get(key),
                "supporting_events": events,
            })
        })
        .collect();
    Value::Array(changed)
}

fn name<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(Value::String(s)) => s,
        _ => "unknown".to_string(),
    }
}

// ---------------------------------------------------------------------------------------------
// Text output
// ---------------------------------------------------------------------------------------------

fn render(r: &Value) -> String {
    let mut out = String::new();
    // Writing to a String cannot fail.
    let _ = render_into(&mut out, r);
    out
}

fn show(v: &Value) -> String {
    match v {
        Value::Null => "-".to_string(),
        Value::String(s) => s.clone(),
        Value::Array(items) if items.is_empty() => "none".to_string(),
        Value::Array(items) => items.iter().map(show).collect::<Vec<_>>().join(", "),
        other => other.to_string(),
    }
}

fn sources(d: &Value) -> String {
    let listed = rows(&d["evidence"]).count() as u64;
    let more = d["evidence_total"].as_u64().unwrap_or(0) - listed;
    let list = show(&d["evidence"]);
    if more == 0 {
        list
    } else {
        format!("{list} and {more} earlier")
    }
}

fn decision_text(d: &Value) -> String {
    if d["verdict"].is_null() {
        "not recorded".to_string()
    } else {
        format!("{} [{}]", show(&d["verdict"]), show(&d["rule"]))
    }
}

fn explain(reason: &Value) -> String {
    let text = serde_json::from_value::<Reason>(reason.clone()).map_or("", Reason::explain);
    format!("{}: {text}", show(reason))
}

fn rows(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

fn render_into(out: &mut String, r: &Value) -> std::fmt::Result {
    let (t, f, c) = (&r["trace"], &r["faithfulness"], &r["comparison"]);
    writeln!(out, "{LABEL}")?;
    writeln!(
        out,
        "Trace: {} records in {} session(s): {} decisions, {} source/state, {} duplicates, {} without a decision, {} gaps",
        t["records"], t["sessions"], t["decisions"], t["source_and_state"], t["duplicates"],
        t["without_decision"], t["gaps"]
    )?;
    writeln!(
        out,
        "Policy supplied as the recorded one: {}\nevt:N is record N of the trace.\n",
        show(&r["baseline_policy"]["policy_sha256"])
    )?;

    writeln!(
        out,
        "1. Does the recorded policy reproduce the recorded verdicts?"
    )?;
    writeln!(
        out,
        "   Compared {} decisions: {} match, {} mismatch, {} insufficient evidence",
        show(&f["coverage"]),
        f["matches"],
        f["mismatches"],
        f["insufficient_evidence"]
    )?;
    for d in rows(&f["decisions"]) {
        write!(
            out,
            "   {:<9} {:<8} {}",
            match d["outcome"].as_str() {
                Some("match") => "MATCH",
                Some("mismatch") => "MISMATCH",
                _ => "UNKNOWN",
            },
            show(&d["event_ref"]),
            d["sink_kind"].as_str().unwrap_or("sink kind not recorded"),
        )?;
        match d["outcome"].as_str() {
            Some("match") => writeln!(
                out,
                "  {}  sources: {}  afterwards: {}",
                decision_text(&d["expected"]),
                sources(d),
                show(&d["after_verdict"]["human"])
            )?,
            Some("mismatch") => writeln!(
                out,
                "  expected {}, actual {}  sources: {}",
                decision_text(&d["expected"]),
                decision_text(&d["actual"]),
                sources(d)
            )?,
            _ => {
                writeln!(out, "  {}", explain(&d["reason"]))?;
                match d["consistent_not_exact"].as_bool() {
                    Some(true) => writeln!(
                        out,
                        "             replay suggests {}; consistent, not counted",
                        show(&d["actual"]["verdict"])
                    )?,
                    Some(false) => writeln!(
                        out,
                        "             replay suggests {}; NOT consistent with the record, not counted",
                        show(&d["actual"]["verdict"])
                    )?,
                    None => {}
                }
            }
        }
    }
    let reads = &f["reads"];
    writeln!(
        out,
        "   Source classes: {} of {} reads match, {} not compared",
        reads["matches"], reads["total"], reads["not_compared"]
    )?;
    if let Some(attempted) = reads["attempted_via_vendor_hook"].as_u64() {
        writeln!(
            out,
            "   Hooks: {attempted} of these are an {READ_INTENT_LABEL}; no record shows that bytes were read or reached a client"
        )?;
    }
    for m in rows(&reads["mismatches"]) {
        writeln!(
            out,
            "   MISMATCH  {:<8} source class expected {}, actual {}",
            show(&m["event_ref"]),
            show(&m["expected"]),
            show(&m["actual"])
        )?;
    }
    writeln!(
        out,
        "   Repeats: {} proposals of an earlier action, {} duplicate holds",
        f["repeated_proposals"], f["duplicate_holds"]
    )?;
    writeln!(
        out,
        "   Result: {}",
        match f["status"].as_str() {
            Some("faithful") => "FAITHFUL for every compared decision".to_string(),
            Some("mismatch") => format!(
                "NOT FAITHFUL, mismatch at seq {}",
                show(&f["mismatch_seqs"])
            ),
            _ => "INSUFFICIENT EVIDENCE to compare any decision".to_string(),
        }
    )?;

    match c["status"].as_str() {
        Some("not_requested") => {}
        Some("refused") => writeln!(
            out,
            "\n2. Candidate policy: NOT COMPARED\n   {}\n   All {} decisions stay uncertain, and so does the change in human review.",
            show(&c["why"]),
            f["decisions_total"]
        )?,
        _ => render_comparison(out, r)?,
    }
    writeln!(out, "\nLimits")?;
    for line in LIMITATIONS {
        writeln!(out, "   - {line}")?;
    }
    Ok(())
}

fn render_comparison(out: &mut String, r: &Value) -> std::fmt::Result {
    let c = &r["comparison"];
    writeln!(
        out,
        "\n2. What would the candidate policy change?  {HYPOTHETICAL}\n   Candidate policy: {}",
        show(&r["candidate_policy"]["policy_sha256"])
    )?;
    impact::render_summary(out, c)?;
    if rows(&c["changed_settings"]).next().is_none() {
        writeln!(out, "   The decision settings are identical.")?;
    }
    for server in rows(&c["impact"]["changed_server_commands"]) {
        writeln!(
            out,
            "   CHANGED   the command of {}, which an export does not show",
            show(server)
        )?;
    }
    for s in rows(&c["changed_settings"]) {
        writeln!(
            out,
            "   CHANGED   {}: {} -> {}  (decisions: {})",
            show(&s["setting"]),
            show(&s["baseline"]),
            show(&s["candidate"]),
            show(&s["supporting_events"])
        )?;
    }
    let first = &c["first_divergence"];
    if first.is_null() {
        writeln!(
            out,
            "   First divergence: none among the decisions with a known result"
        )?;
    } else if first["kind"] == "decision" {
        writeln!(
            out,
            "   First divergence: {} in {}: {}",
            show(&first["event_ref"]),
            show(&first["session"]),
            show(&first["change"])
        )?;
    } else {
        writeln!(
            out,
            "   First divergence: {} in {}: a call the recorded policy did not gate would now need a decision",
            show(&first["event_ref"]),
            show(&first["session"])
        )?;
    }
    for call in rows(&c["undetermined_calls"]) {
        writeln!(
            out,
            "   UNKNOWN   {:<8} {}",
            show(&call["event_ref"]),
            explain(&call["reason"])
        )?;
    }
    for d in rows(&c["decisions"]) {
        write!(
            out,
            "   {:<9} {:<8} ",
            show(&d["status"]).to_uppercase(),
            show(&d["event_ref"])
        )?;
        if d["status"] == "unknown" {
            writeln!(out, "{}", explain(&d["reason"]))?;
            continue;
        }
        write!(out, "{}", show(&d["baseline"]["verdict"]))?;
        if d["status"] == "changed" {
            write!(out, " -> {}", show(&d["candidate"]["verdict"]))?;
        }
        writeln!(out, "  sources: {}", sources(&d["candidate_input"]))?;
    }
    impact::render_changes(out, r)?;
    let n = &c["counts"];
    writeln!(
        out,
        "   Of {} decisions: changed {}, unchanged {}, hypothetical {}, unknown {}",
        c["decisions_total"], n["changed"], n["unchanged"], n["hypothetical"], n["unknown"]
    )?;
    let v = &c["verdicts"]["recorded_prefix"];
    let cell = |key: &str| {
        format!(
            "{} {} -> {} ({:+})",
            key.replace('_', " "),
            v[key]["baseline"],
            v[key]["candidate"],
            v[key]["delta"].as_i64().unwrap_or(0)
        )
    };
    writeln!(
        out,
        "   Up to each session's first divergence: {}, {}, {}",
        cell("permitted"),
        cell("review_required"),
        cell("refused")
    )?;
    Ok(())
}
