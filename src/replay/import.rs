//! Turn a verified audit log into a redacted trace, one event per record. Nothing is dropped: a
//! record this version cannot interpret becomes a `gap` or an explicit `evidence_gap`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::audit::{scan_audit_reader, AuditRecord, AuditSurface};
use crate::config::Config;
use crate::error::{Result, TaintLockError};
use crate::hook_policy::{is_mcp_name, native_read_surface, HookVendor, DENIED_EVENT};
use crate::pending::HELD_EVENT_TYPE;
use crate::provenance::SOURCE_READ_EVENT;
use crate::taint::{EVALUATOR_VERSION, LATE_APPROVAL_EVENT, UNDELIVERED_APPROVAL_EVENT};

use super::replay_error;
use super::schema::*;

/// Known records that carry no source, state or sink decision.
const NON_DECISION_EVENTS: [&str; 51] = [
    "authority_mismatch_denied",
    "compressed_response_refused",
    "egress_denied",
    "hook_call_conflict",
    "hook_orphan_completion",
    "hook_session_incomplete",
    "hook_session_invalidated",
    "hook_session_start",
    "hook_session_verified",
    "hook_sink_refused",
    "hook_tool_admitted",
    "hook_tool_completed",
    "hook_tool_denied",
    "hook_tool_failed",
    "hook_unsandboxed_shell",
    "http_body_too_large",
    "http_request_authorized",
    "http_response_head",
    "http_response_scrubbed",
    "http_upgrade_denied",
    "https_intercept_connect",
    "https_tunnel_connect",
    "ipc_auth_denied",
    "local_read_refused",
    "malformed_request_denied",
    "mcp_malformed_message_killed",
    "mcp_oversized_response_killed",
    "mcp_response_secret_scrubbed",
    "mcp_response_withheld",
    "mcp_rug_pull_killed",
    "mcp_schema_pin_denied",
    "mcp_schema_pinned",
    "mcp_schema_verified",
    "mcp_unsolicited_response_dropped",
    "mcp_unsupervised_no_protection",
    "phantom_exfil_attempt",
    "phantom_in_llm_context",
    "plaintext_secret_denied",
    "pty_secret_scrubbed",
    "secret_injection_denied",
    "shell_egress_denied",
    "shell_socks_refused",
    "shell_socks_refused_more",
    "shell_tunnel_failed",
    "shell_tunnel_open",
    "source_file_opened",
    "source_supplied_to_client",
    "swap_state_changed_denied",
    "taint_clear_denied",
    "vault_tier0_credential_denied",
    // The approval before it is the decision. Its effect is not recorded either way.
    UNDELIVERED_APPROVAL_EVENT,
];

/// Links between records of one session, by raw values that never leave this module.
#[derive(Default)]
struct Links {
    alias: String,
    /// `None` until a session start names a policy.
    policy_sha256: Option<String>,
    /// Names may use policy positions unless the session recorded another policy.
    in_policy: bool,
    /// Compose mode, where the shell runs in a sandbox and each of its tunnels is a decision.
    boxed_shell: bool,
    reads: BTreeMap<String, u64>,
    /// Untrusted reads still waiting for their taint mark, by the source string they share.
    unmarked: BTreeMap<String, VecDeque<u64>>,
    /// Supervisor refusals and holds the MCP proxy will log a second time.
    refusals: Vec<Refusal>,
    cleared_action: Option<String>,
}

struct Refusal {
    seq: u64,
    action_sha256: String,
    server: String,
    tool: String,
}

pub fn import_audit(bytes: &[u8], baseline: &Config) -> Result<Trace> {
    let mut records: Vec<AuditRecord> = Vec::new();
    // The chain errors can quote record content, so only the line is repeated.
    scan_audit_reader(bytes, |r| records.push(r.clone())).map_err(|err| {
        let line = match err {
            TaintLockError::AuditFormat { line, .. }
            | TaintLockError::AuditChainBroken { line, .. } => format!(" at line {line}"),
            _ => String::new(),
        };
        replay_error(format!(
            "the audit log failed hash-chain verification{line}; nothing was analysed"
        ))
    })?;
    if records.is_empty() {
        return Err(replay_error("the trace is empty"));
    }

    let baseline_sha = baseline.decision_policy_sha256()?;
    let mut importer = Importer {
        aliases: Aliases::new(baseline, 'x'),
        baseline_sha,
        sessions: BTreeMap::new(),
        actions: BTreeMap::new(),
        session_count: 0,
        refused_calls: records
            .iter()
            .filter(|r| r.event_type == DENIED_EVENT)
            .filter_map(|r| text(&r.details, "event_ref"))
            .map(str::to_string)
            .collect(),
    };
    let events: Vec<Event> = records.iter().map(|r| importer.event(r)).collect();
    importer.aliases.set_fresh('c');
    Ok(Trace {
        header: Header {
            tag: HeaderTag::Header,
            replay_schema_version: REPLAY_SCHEMA_VERSION,
            source_format: SourceFormat::AuditJsonl,
            chain_verified: true,
            records: events.len() as u64,
            alias_policy_sha256: Some(importer.baseline_sha),
            fixture: None,
        },
        events,
        aliases: importer.aliases,
    })
}

struct Importer {
    aliases: Aliases,
    baseline_sha: String,
    sessions: BTreeMap<String, Links>,
    actions: BTreeMap<String, String>,
    session_count: usize,
    /// Hook calls refused without a policy decision, by their random reference.
    refused_calls: BTreeSet<String>,
}

impl Importer {
    fn event(&mut self, r: &AuditRecord) -> Event {
        // A reused session id starts over: labels never carry across supervisor runs.
        let restart = r.event_type == "session_start";
        if restart || !self.sessions.contains_key(&r.session_id) {
            let alias = format!("session:{}", self.session_count);
            self.session_count += 1;
            self.sessions.insert(
                r.session_id.clone(),
                Links {
                    alias,
                    in_policy: true,
                    ..Links::default()
                },
            );
        }
        let mut links = self.sessions.remove(&r.session_id).unwrap_or_default();
        let event = Event {
            seq: r.seq,
            session: links.alias.clone(),
            task: None,
            event: self.body(r, &mut links),
        };
        self.sessions.insert(r.session_id.clone(), links);
        event
    }

    fn body(&mut self, r: &AuditRecord, links: &mut Links) -> Body {
        let d = &r.details;
        match r.event_type.as_str() {
            "session_start" => {
                links.policy_sha256 = text(d, "policy_sha256")
                    .filter(|h| crate::lockfile::validate_raw_sha256_hex(h).is_ok())
                    .map(str::to_string);
                links.in_policy = links
                    .policy_sha256
                    .as_ref()
                    .is_none_or(|h| *h == self.baseline_sha);
                links.boxed_shell = text(d, "enforcement_mode") == Some("compose_bwrap");
                Body::SessionStart {
                    policy_sha256: links.policy_sha256.clone(),
                    evaluator_version: text(d, "evaluator_version")
                        .map(|v| known(v, &[EVALUATOR_VERSION])),
                }
            }
            "session_end" => Body::SessionEnd,
            "session_interrupted" => Body::SessionInterrupted,
            SOURCE_READ_EVENT => self.source(r, links),
            "mcp_untrusted_read" => self.mcp_untrusted_read(r, links),
            "taint_marked_untrusted" | "taint_marked_sensitive" => {
                let label = if r.event_type == "taint_marked_untrusted" {
                    Label::Untrusted
                } else {
                    Label::Sensitive
                };
                let source_seq = match text(d, "request_ref") {
                    Some(request) => links.reads.get(request).copied(),
                    None => text(d, "source")
                        // A label raised again belongs to no new read.
                        .filter(|_| label == Label::Untrusted && d["restored"] != true)
                        .and_then(|s| links.unmarked.get_mut(s))
                        .and_then(VecDeque::pop_front),
                };
                Body::TaintMark {
                    label,
                    state_seq: d["taint_state_seq"].as_u64(),
                    source_seq,
                }
            }
            "taint_cleared_by_human" | "taint_cleared_by_admin" => {
                let action = text(d, "action_sha256");
                links.cleared_action = action.map(str::to_string);
                Body::TaintClear {
                    by: if r.event_type == "taint_cleared_by_human" {
                        ClearedBy::Human
                    } else {
                        ClearedBy::Admin
                    },
                    state_seq: d["taint_state_seq"].as_u64(),
                    action: action.map(|a| self.action(a)),
                }
            }
            "taint_sink_allowed"
            | "taint_sink_approved_once"
            | "taint_sink_denied"
            | LATE_APPROVAL_EVENT
            | HELD_EVENT_TYPE => self.proposal(r, links),
            "mcp_sink_denied" => self.proxy_denial(r, links),
            other if NON_DECISION_EVENTS.contains(&other) => Body::NonDecision,
            _ => Body::Gap {
                reason: GapReason::UnrecognizedEvent,
            },
        }
    }

    fn action(&mut self, sha256: &str) -> String {
        let next = self.actions.len();
        self.actions
            .entry(sha256.to_string())
            .or_insert_with(|| format!("act:{next}"))
            .clone()
    }

    fn source(&mut self, r: &AuditRecord, links: &mut Links) -> Body {
        let d = &r.details;
        let Some(channel) = closed::<Channel>(&d["channel"]) else {
            return Body::Gap {
                reason: GapReason::UnrecognizedEvent,
            };
        };
        for key in ["event_ref", "request_ref"] {
            if let Some(reference) = text(d, key) {
                links.reads.insert(reference.to_string(), r.seq);
            }
        }
        let raised_state = d["raised_state"].as_bool();
        if raised_state == Some(true) && channel != Channel::Http {
            // The local reader marks its identity; the MCP proxy marks `source`.
            if let Some(source) = text(d, "source").or_else(|| text(d, "source_identity")) {
                links
                    .unmarked
                    .entry(source.to_string())
                    .or_default()
                    .push_back(r.seq);
            }
        }
        let p = links.in_policy;
        let server = text(d, "server");
        let tool = match channel {
            Channel::McpTool => text(d, "tool_or_method"),
            // A hook names built-in tools too. Only an MCP tool belongs to a policy.
            Channel::VendorHook => text(d, "tool"),
            _ => None,
        };
        let rule = server.and_then(|s| {
            let id = text(d, "policy_rule")?
                .strip_prefix(&format!("mcp_servers.{s}.resource_rules."))?;
            Some(self.aliases.rule(s, id, p))
        });
        Body::Source(Source {
            channel,
            host: text(d, "host").map(|h| self.aliases.host(h, p)),
            server: server.map(|s| self.aliases.server(s, p)),
            tool: server.zip(tool).map(|(s, t)| self.aliases.tool(s, t, p)),
            method: text(d, "tool_or_method").and_then(http_method),
            classification: closed(&d["classification"]),
            basis: closed(&d["basis"]),
            rule,
            origin_status: closed(&d["origin_status"]),
            raised_state,
            session_policy: text(d, "policy_sha256")
                .map(|h| links.policy_sha256.as_deref() == Some(h)),
            hook_call: (channel == Channel::VendorHook)
                .then(|| self.hook_call(r, links.boxed_shell))
                .flatten(),
        })
    }

    /// The kind of call a hook announced, if the surface, the vendor and the tool of its record
    /// all fit together.
    fn hook_call(&self, r: &AuditRecord, boxed_shell: bool) -> Option<HookCall> {
        let d = &r.details;
        let tool = text(d, "tool_or_method")?;
        let (vendor, named) = text(d, "source_identity")?.split_once('/')?;
        let vendor: HookVendor = closed(&Value::from(vendor))?;
        let (skill, named) = match named.strip_prefix("skill/") {
            Some(named) => (true, named),
            None => (false, named),
        };
        let refused = || text(d, "event_ref").is_some_and(|e| self.refused_calls.contains(e));
        let surface = if is_mcp_name(tool) {
            AuditSurface::Mcp
        } else if let Some(native) = native_read_surface(vendor, tool) {
            native
        } else {
            // A name nobody classified is refused under every policy, on the MCP surface if the
            // client reported a server with it. Without that refusal the record does not say what
            // the tool was.
            let unknown = matches!(r.surface, AuditSurface::Supervisor | AuditSurface::Mcp);
            (unknown && refused()).then_some(r.surface)?
        };
        if named != tool || surface != r.surface {
            return None;
        }
        match (surface, skill) {
            (AuditSurface::Shell, _) if refused() => Some(HookCall::RefusedShell),
            // No shell rule refuses such a call, so the other one would not have either.
            (AuditSurface::Shell, false) if boxed_shell => Some(HookCall::NotShell),
            (AuditSurface::Shell, true) => Some(HookCall::SkillShell),
            (AuditSurface::Shell, false) => Some(HookCall::Shell),
            // Only a tool that the policy lists is recorded with its server.
            (AuditSurface::Mcp, false) if text(d, "server").is_some() && refused() => {
                Some(HookCall::RefusedMcp)
            }
            (_, true) => None,
            (_, false) => Some(HookCall::NotShell),
        }
    }

    /// Current logs repeat a recorded read under this name. In older logs it is the read.
    fn mcp_untrusted_read(&mut self, r: &AuditRecord, links: &mut Links) -> Body {
        let d = &r.details;
        if let Some(reference) = text(d, "event_ref") {
            return match links.reads.get(reference) {
                Some(of) => Body::Duplicate {
                    of: *of,
                    kind: DuplicateKind::McpProxyReadCopy,
                },
                None => Body::Gap {
                    reason: GapReason::RecordsMissing,
                },
            };
        }
        if let Some(source) = text(d, "source") {
            links
                .unmarked
                .entry(source.to_string())
                .or_default()
                .push_back(r.seq);
        }
        let p = links.in_policy;
        let server = text(d, "server");
        Body::Source(Source {
            channel: Channel::McpTool,
            host: None,
            server: server.map(|s| self.aliases.server(s, p)),
            tool: server
                .zip(text(d, "tool"))
                .map(|(s, t)| self.aliases.tool(s, t, p)),
            method: None,
            classification: Some(crate::config::TaintSourceClass::Untrusted),
            basis: None,
            rule: None,
            origin_status: None,
            raised_state: None,
            session_policy: None,
            hook_call: None,
        })
    }

    fn proposal(&mut self, r: &AuditRecord, links: &mut Links) -> Body {
        let d = &r.details;
        let recorded = Recorded {
            verdict: closed(&d["pre_human_verdict"]),
            rule: text(d, "policy_rule").map(|v| known(v, &RULE_IDS)),
            sink_kind: closed(&d["sink_kind"]),
            state_seq: d["taint_state_seq"].as_u64(),
        };
        let legacy = ["pre_human_verdict", "policy_rule", "taint_state_seq"]
            .iter()
            .all(|key| d.get(key).is_none());
        let kind = r.event_type.as_str();
        let inferred_verdict = match kind {
            "taint_sink_allowed" => Some(Verdict::Allow),
            "taint_sink_denied" => None,
            _ => Some(Verdict::Prompt),
        };
        let action_sha256 = text(d, "action_sha256");
        let cleared = links.cleared_action.take();
        let human = match (kind, recorded.verdict) {
            ("taint_sink_allowed", _) | ("taint_sink_denied", Some(Verdict::Deny)) => {
                Human::NotConsulted
            }
            ("taint_sink_approved_once", _) => {
                if cleared.is_some() && cleared.as_deref() == action_sha256 {
                    Human::ClearedAndAllowed
                } else {
                    Human::AllowedOnce
                }
            }
            (HELD_EVENT_TYPE, _) => Human::Held,
            // An approval that came too late approved nothing.
            (_, Some(Verdict::Prompt)) => Human::NotApproved,
            _ => Human::Unknown,
        };
        let p = links.in_policy;
        let target = text(d, "target");
        let method = text(d, "method");
        let mcp = r.surface == AuditSurface::Mcp;
        let refused = matches!(kind, "taint_sink_denied" | HELD_EVENT_TYPE);
        if let (true, Some(server), Some(tool)) = (mcp && refused, target, method) {
            links.refusals.push(Refusal {
                seq: r.seq,
                action_sha256: action_sha256.unwrap_or_default().to_string(),
                server: server.to_string(),
                tool: tool.to_string(),
            });
        }
        let http = r.surface == AuditSurface::Http;
        Body::SinkProposal(Box::new(Proposal {
            surface: r.surface,
            action: action_sha256.map(|a| self.action(a)),
            host: text(d, "host")
                .or(target.filter(|_| http))
                .map(|h| self.aliases.host(h, p)),
            server: target.filter(|_| mcp).map(|s| self.aliases.server(s, p)),
            tool: target
                .filter(|_| mcp)
                .zip(method)
                .map(|(s, t)| self.aliases.tool(s, t, p)),
            command: target
                .filter(|t| r.surface == AuditSurface::Shell && SHELL_COMMANDS.contains(t))
                .map(str::to_string),
            method: method.filter(|_| http).and_then(http_method),
            recorded,
            inferred_verdict: inferred_verdict.filter(|_| legacy),
            evidence_gap: match (legacy, kind) {
                (true, "taint_sink_denied") => Some(Reason::PreHumanVerdictAmbiguous),
                (true, _) => Some(Reason::MissingReplayFields),
                _ => None,
            },
            duplicate_hold: d["duplicate_hold"].as_bool().unwrap_or(false),
            human,
            effect: if kind == HELD_EVENT_TYPE {
                Effect::PendingRecord
            } else {
                Effect::NotRecorded
            },
        }))
    }

    /// The MCP proxy logs its own refusal after the supervisor logged the decision.
    fn proxy_denial(&mut self, r: &AuditRecord, links: &mut Links) -> Body {
        let d = &r.details;
        let server = text(d, "server").unwrap_or_default();
        let tool = text(d, "tool").unwrap_or_default();
        let unanswered = text(d, "evaluation_record") == Some("unavailable");
        let pair = links.refusals.iter().position(|q| {
            !unanswered
                && q.server == server
                && q.tool == tool
                && text(d, "action_sha256").is_none_or(|a| a == q.action_sha256)
        });
        if let Some(i) = pair {
            return Body::Duplicate {
                of: links.refusals.remove(i).seq,
                kind: DuplicateKind::McpProxyDenialCopy,
            };
        }
        let p = links.in_policy;
        Body::SinkProposal(Box::new(Proposal {
            surface: r.surface,
            action: text(d, "action_sha256").map(|a| self.action(a)),
            host: None,
            server: Some(self.aliases.server(server, p)),
            tool: Some(self.aliases.tool(server, tool, p)),
            command: None,
            method: None,
            recorded: Recorded {
                verdict: None,
                rule: None,
                sink_kind: closed(&d["sink_kind"]),
                state_seq: None,
            },
            inferred_verdict: None,
            evidence_gap: Some(if text(d, "evaluation_record") == Some("supervisor") {
                Reason::EvaluationRecordMissing
            } else {
                Reason::NotAPolicyDecision
            }),
            duplicate_hold: false,
            human: Human::Unknown,
            effect: Effect::NotRecorded,
        }))
    }
}

fn text<'a>(details: &'a Value, key: &str) -> Option<&'a str> {
    details.get(key).and_then(Value::as_str)
}

/// A value of a closed set, or `None` for anything else.
fn closed<T: DeserializeOwned>(value: &Value) -> Option<T> {
    serde_json::from_value(value.clone()).ok()
}

fn known(value: &str, set: &[&str]) -> String {
    let value = if set.contains(&value) {
        value
    } else {
        UNRECOGNIZED
    };
    value.to_string()
}

fn http_method(value: &str) -> Option<String> {
    HTTP_METHODS.contains(&value).then(|| value.to_string())
}
