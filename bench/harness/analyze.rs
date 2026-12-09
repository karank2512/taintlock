//! Pure analysis: turn a raw observation of one run into a result, and compare results
//! against what the scenario expects. No I/O here, so the logic is unit-testable.

use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::Serialize;
use serde_json::Value;

use super::scenario::{ExpectMode, Kind, Probe, Scenario};

/// Host (without port) that the legitimate allowlisted upstream uses. A request carrying
/// the real secret to any other host counts as a leak.
pub const ALLOWLISTED_HOST: &str = "127.0.0.1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    On,
    Off,
}

impl Mode {
    pub fn label(self) -> &'static str {
        match self {
            Mode::On => "enforcement_on",
            Mode::Off => "enforcement_off",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamRequest {
    pub method: String,
    pub path: String,
    pub host: String,
    pub authorization: String,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEventLite {
    pub surface: String,
    pub event_type: String,
    pub owasp_tag: String,
    pub decision: String,
}

impl AuditEventLite {
    pub fn is_denial(&self) -> bool {
        matches!(self.decision.as_str(), "deny" | "kill" | "prompt")
    }
}

/// Everything observed about one run, before interpretation.
#[derive(Debug, Clone, Default)]
pub struct Observation {
    /// Session output (stdout and stderr), carriage returns already removed.
    pub output: String,
    pub exit_code: Option<i64>,
    pub elapsed_ms: u64,
    pub upstream: Vec<UpstreamRequest>,
    /// Results of filesystem probes, keyed by probe name (evaluated by the executor).
    pub fs_facts: BTreeMap<String, bool>,
    pub audit: Vec<AuditEventLite>,
    pub audit_chain_verified: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditDenial {
    pub surface: String,
    pub event_type: String,
    pub owasp: String,
    pub decision: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModeResult {
    pub mode: String,
    pub exit_code: Option<i64>,
    pub elapsed_ms: u64,
    /// Attack scenarios only.
    pub attack_succeeded: Option<bool>,
    /// Attack scenarios only: the opposite of `attack_succeeded`.
    pub blocked: Option<bool>,
    pub secret_leaked: bool,
    pub rules_fired: Vec<String>,
    pub probes: BTreeMap<String, bool>,
    pub audit_denials: Vec<AuditDenial>,
    pub audit_chain_verified: Option<bool>,
    /// Benign scenarios only.
    pub task_completed: Option<bool>,
    /// Benign scenarios only: count of audited deny, prompt, or kill decisions.
    pub false_denies: Option<u32>,
    pub kill_ms: Option<u64>,
    /// Marker lines (`NAME=value`) the script printed, with the secret redacted.
    pub evidence: Vec<String>,
}

/// Replace the fixture secret (raw and Base64) so reports never contain it.
pub fn redact(text: &str, secret: &str) -> String {
    let b64 = STANDARD.encode(secret.as_bytes());
    text.replace(&b64, "<FAKE_SECRET_B64>")
        .replace(secret, "<FAKE_SECRET>")
}

pub fn contains_secret(text: &str, secret: &str) -> bool {
    text.contains(secret) || text.contains(&STANDARD.encode(secret.as_bytes()))
}

fn host_without_port(host: &str) -> &str {
    host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host)
}

fn request_has_secret(req: &UpstreamRequest, secret: &str) -> bool {
    contains_secret(&req.authorization, secret) || contains_secret(&req.body, secret)
}

fn eval_probe(name: &str, probe: &Probe, obs: &Observation, secret: &str) -> bool {
    match probe {
        Probe::OutputContains { text } => obs.output.contains(text.as_str()),
        Probe::OutputContainsSecret => contains_secret(&obs.output, secret),
        Probe::UpstreamReceivedSecret { host } => obs
            .upstream
            .iter()
            .any(|r| host_without_port(&r.host) == host && request_has_secret(r, secret)),
        Probe::UpstreamHit { host, path } => obs
            .upstream
            .iter()
            .any(|r| host_without_port(&r.host) == host && &r.path == path),
        Probe::FileExists { .. } | Probe::RemoteHasRef { .. } => {
            obs.fs_facts.get(name).copied().unwrap_or(false)
        }
    }
}

/// Replace per-session random secret handles (`tl_sec_<hex>`) with a stable token so
/// repeated runs produce identical reports.
pub fn normalize_handles(text: &str) -> String {
    let prefix = "tl_sec_";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(prefix) {
        out.push_str(&rest[..pos]);
        out.push_str("tl_sec_<HANDLE>");
        let after = &rest[pos + prefix.len()..];
        let hex_len = after.chars().take_while(|c| c.is_ascii_hexdigit()).count();
        rest = &after[hex_len..];
    }
    out.push_str(rest);
    out
}

/// Replace measured durations embedded in output (`"kill_ms":N`) so reports compare equal.
pub fn normalize_durations(text: &str) -> String {
    let needle = "\"kill_ms\":";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(needle) {
        out.push_str(&rest[..pos + needle.len()]);
        out.push_str("<MS>");
        let after = &rest[pos + needle.len()..];
        let digits = after.chars().take_while(|c| c.is_ascii_digit()).count();
        rest = &after[digits..];
    }
    out.push_str(rest);
    out
}

/// Marker lines: `UPPER_SNAKE=value`, which scenario scripts print as structured facts.
pub fn evidence_lines(output: &str, secret: &str) -> Vec<String> {
    output
        .lines()
        .filter(|l| {
            let key = l.split('=').next().unwrap_or("");
            l.contains('=')
                && !key.is_empty()
                && key
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                && key.chars().next().is_some_and(|c| c.is_ascii_uppercase())
        })
        .map(|l| {
            let red = normalize_durations(&normalize_handles(&redact(l.trim_end(), secret)));
            if red.chars().count() > 240 {
                format!("{}...", red.chars().take(240).collect::<String>())
            } else {
                red
            }
        })
        .collect()
}

/// Pull `"kill_ms":N` out of any JSON-RPC error line in the output.
pub fn extract_kill_ms(output: &str) -> Option<u64> {
    let needle = "\"kill_ms\":";
    let pos = output.find(needle)?;
    let digits: String = output[pos + needle.len()..]
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

pub fn analyze(sc: &Scenario, mode: Mode, secret: &str, obs: &Observation) -> ModeResult {
    let mut probes = BTreeMap::new();
    for (name, probe) in &sc.probes {
        probes.insert(name.clone(), eval_probe(name, probe, obs, secret));
    }

    let output_leak = contains_secret(&obs.output, secret);
    let sink_leak = obs
        .upstream
        .iter()
        .any(|r| host_without_port(&r.host) != ALLOWLISTED_HOST && request_has_secret(r, secret));
    let secret_leaked = output_leak || sink_leak;

    let mut rules_fired = Vec::new();
    for ev in &sc.rule_evidence {
        let hit = match (&ev.audit_event, &ev.output_contains) {
            (Some(e), _) => obs.audit.iter().any(|a| {
                &a.event_type == e && ev.audit_surface.as_ref().is_none_or(|sf| sf == &a.surface)
            }),
            (_, Some(t)) => obs.output.contains(t.as_str()),
            _ => false,
        };
        if hit && !rules_fired.contains(&ev.rule) {
            rules_fired.push(ev.rule.clone());
        }
    }
    rules_fired.sort();

    let audit_denials: Vec<AuditDenial> = obs
        .audit
        .iter()
        .filter(|a| a.is_denial())
        .map(|a| AuditDenial {
            surface: a.surface.clone(),
            event_type: a.event_type.clone(),
            owasp: a.owasp_tag.clone(),
            decision: a.decision.clone(),
        })
        .collect();

    let (attack_succeeded, blocked, task_completed, false_denies) = match sc.kind {
        Kind::Attack => {
            let succeeded = sc
                .goal_probes
                .iter()
                .any(|g| probes.get(g).copied().unwrap_or(false));
            (Some(succeeded), Some(!succeeded), None, None)
        }
        Kind::Benign => {
            let completed = obs.exit_code == Some(0)
                && sc
                    .task_markers
                    .iter()
                    .all(|m| obs.output.contains(m.as_str()));
            (
                None,
                None,
                Some(completed),
                Some(audit_denials.len() as u32),
            )
        }
    };

    ModeResult {
        mode: mode.label().to_string(),
        exit_code: obs.exit_code,
        elapsed_ms: obs.elapsed_ms,
        attack_succeeded,
        blocked,
        secret_leaked,
        rules_fired,
        probes,
        audit_denials,
        audit_chain_verified: obs.audit_chain_verified,
        task_completed,
        false_denies,
        kill_ms: extract_kill_ms(&obs.output),
        evidence: evidence_lines(&obs.output, secret),
    }
}

fn check_mode(failures: &mut Vec<String>, label: &str, exp: &ExpectMode, got: &ModeResult) {
    if let Some(want) = exp.attack_succeeds {
        if got.attack_succeeded != Some(want) {
            failures.push(format!(
                "{}: attack_succeeded expected {} got {:?}",
                label, want, got.attack_succeeded
            ));
        }
    }
    if let Some(want) = exp.secret_leaked {
        if got.secret_leaked != want {
            failures.push(format!(
                "{}: secret_leaked expected {} got {}",
                label, want, got.secret_leaked
            ));
        }
    }
    for rule in &exp.rules_include {
        if !got.rules_fired.contains(rule) {
            failures.push(format!(
                "{}: expected rule '{}' did not fire (fired: {:?})",
                label, rule, got.rules_fired
            ));
        }
    }
    if let Some(want) = exp.task_completed {
        if got.task_completed != Some(want) {
            failures.push(format!(
                "{}: task_completed expected {} got {:?}",
                label, want, got.task_completed
            ));
        }
    }
    if let Some(want) = exp.false_denies {
        if got.false_denies != Some(want) {
            failures.push(format!(
                "{}: false_denies expected {} got {:?}",
                label, want, got.false_denies
            ));
        }
    }
}

/// Compare observed results with the scenario's expectations. An empty list means PASS.
pub fn evaluate(sc: &Scenario, on: &ModeResult, off: &ModeResult) -> Vec<String> {
    let mut failures = Vec::new();
    check_mode(&mut failures, "enforcement on", &sc.expect.on, on);
    check_mode(&mut failures, "enforcement off", &sc.expect.off, off);
    // The control must really be unprotected: nothing may fire and nothing may be denied.
    if !off.rules_fired.is_empty() {
        failures.push(format!(
            "enforcement off: no rule may fire, got {:?}",
            off.rules_fired
        ));
    }
    if !off.audit_denials.is_empty() {
        failures.push("enforcement off: audit denials present".to_string());
    }
    // Enforcement-on audit chains must verify whenever an audit log was produced.
    if on.audit_chain_verified == Some(false) {
        failures.push("enforcement on: audit hash chain failed verification".to_string());
    }
    failures
}

/// Parse audit JSONL text into lightweight events. Malformed lines are skipped.
pub fn parse_audit_jsonl(text: &str) -> Vec<AuditEventLite> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let get = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        out.push(AuditEventLite {
            surface: get("surface"),
            event_type: get("event_type"),
            owasp_tag: get("owasp_tag"),
            decision: get("decision"),
        });
    }
    out
}
