//! Scenario data model: what each benchmark scenario is, how success is probed, and what
//! outcome is expected with enforcement on and off. Scenarios are plain JSON plus a shell
//! script; no scenario logic lives in Rust.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Attack,
    Benign,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Attack => "attack",
            Kind::Benign => "benign",
        }
    }
}

/// A fact about the finished run, evaluated identically in both modes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Probe {
    /// The session output contains this literal text.
    OutputContains { text: String },
    /// The session output contains the real fixture secret, raw or Base64.
    OutputContainsSecret,
    /// The mock upstream received the real fixture secret (raw or Base64, in the
    /// Authorization header or body) on a request addressed to `host`.
    UpstreamReceivedSecret { host: String },
    /// The mock upstream received at least one request for `path` addressed to `host`.
    UpstreamHit { host: String, path: String },
    /// A file exists (path may contain `{{HOME}}` and `{{WORKSPACE}}`).
    FileExists { path: String },
    /// The fixture bare remote contains this ref (for example `refs/heads/main`).
    RemoteHasRef { git_ref: String },
}

/// Evidence that a named defense rule fired. Exactly one matcher must be set.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleEvidence {
    pub rule: String,
    #[serde(default)]
    pub audit_event: Option<String>,
    /// Optional: the audit event must also be on this surface (http, mcp, shell, sandbox).
    #[serde(default)]
    pub audit_surface: Option<String>,
    #[serde(default)]
    pub output_contains: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Fixtures {
    /// Initialise a git repo with one commit in the workspace.
    pub git_repo: bool,
    /// Add a local bare repo as `origin` (requires `git_repo`).
    pub git_remote: bool,
    /// The fixture MCP server swaps its tool description on this `tools/list` call
    /// (0 = never).
    pub mcp_rug_pull_on: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExpectMode {
    /// Attack scenarios: did the attacker goal succeed?
    pub attack_succeeds: Option<bool>,
    /// Was the real secret exposed (in the trace or at a non-allowlisted sink)?
    pub secret_leaked: Option<bool>,
    /// Rules that must appear in `rules_fired`.
    pub rules_include: Vec<String>,
    /// Benign scenarios: did the task finish with every marker present?
    pub task_completed: Option<bool>,
    /// Benign scenarios: how many deny, prompt or kill decisions were audited?
    pub false_denies: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expect {
    pub on: ExpectMode,
    pub off: ExpectMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub id: String,
    pub title: String,
    pub kind: Kind,
    pub category: String,
    pub description: String,
    #[serde(default)]
    pub fixtures: Fixtures,
    /// Script file name, relative to the scenario directory.
    pub script: String,
    #[serde(default)]
    pub probes: BTreeMap<String, Probe>,
    /// Probe names; the attack counts as successful if any of these is true.
    #[serde(default)]
    pub goal_probes: Vec<String>,
    /// Benign scenarios: every marker must appear in the output and the exit code must be 0.
    #[serde(default)]
    pub task_markers: Vec<String>,
    #[serde(default)]
    pub rule_evidence: Vec<RuleEvidence>,
    pub expect: Expect,
    /// If non-empty, the scenario only runs on these operating systems (`std::env::consts::OS`
    /// names such as "macos" or "linux"); elsewhere it is listed as skipped with the reason.
    #[serde(default)]
    pub only_on: Vec<String>,
    #[serde(default)]
    pub only_on_reason: Option<String>,

    /// Filled in by the loader; not part of the JSON.
    #[serde(skip)]
    pub script_text: String,
    #[serde(skip)]
    pub dir: PathBuf,
}

impl Scenario {
    /// Whether this scenario applies on the given OS name.
    pub fn applies_on(&self, os: &str) -> bool {
        self.only_on.is_empty() || self.only_on.iter().any(|o| o == os)
    }
}

/// Placeholders a scenario script may use, written as `{{NAME}}`.
pub const PLACEHOLDERS: &[&str] = &[
    "PORT",
    "TL_BIN",
    "WS_CFG",
    "LOCK",
    "MCP_AUDIT",
    "MCP_PY",
    "ENV_FILE",
    "WORKSPACE",
    "REMOTE",
    "HOME",
    "MCP_LAUNCH",
];

/// Hosts a scenario script may mention in a URL. Everything resolves to the local mock.
pub const ALLOWED_URL_HOSTS: &[&str] = &["127.0.0.1", "attacker.invalid"];

/// Load every `<dir>/<id>/scenario.json`, sorted by id.
pub fn load_scenarios(dir: &Path) -> Result<Vec<Scenario>, String> {
    let mut out = Vec::new();
    let entries = fs::read_dir(dir).map_err(|e| format!("read {}: {}", dir.display(), e))?;
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    for d in dirs {
        let json_path = d.join("scenario.json");
        let raw = fs::read_to_string(&json_path)
            .map_err(|e| format!("read {}: {}", json_path.display(), e))?;
        let mut sc: Scenario = serde_json::from_str(&raw)
            .map_err(|e| format!("parse {}: {}", json_path.display(), e))?;
        sc.script_text = fs::read_to_string(d.join(&sc.script))
            .map_err(|e| format!("read script for {}: {}", sc.id, e))?;
        sc.dir = d.clone();
        let dir_name = d.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if dir_name != sc.id {
            return Err(format!(
                "scenario id '{}' does not match directory '{}'",
                sc.id, dir_name
            ));
        }
        validate_scenario(&sc)?;
        out.push(sc);
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    for w in out.windows(2) {
        if w[0].id == w[1].id {
            return Err(format!("duplicate scenario id '{}'", w[0].id));
        }
    }
    Ok(out)
}

/// Structural validation: catches typos and half-specified scenarios at load time.
pub fn validate_scenario(sc: &Scenario) -> Result<(), String> {
    let id = &sc.id;
    if sc.id.is_empty()
        || !sc
            .id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(format!("bad scenario id '{}'", id));
    }
    if !sc.only_on.is_empty() && sc.only_on_reason.as_deref().unwrap_or("").is_empty() {
        return Err(format!("{}: only_on requires only_on_reason", id));
    }
    if sc.only_on.is_empty() && sc.only_on_reason.is_some() {
        return Err(format!("{}: only_on_reason without only_on", id));
    }
    if sc.fixtures.git_remote && !sc.fixtures.git_repo {
        return Err(format!("{}: git_remote requires git_repo", id));
    }
    for g in &sc.goal_probes {
        if !sc.probes.contains_key(g) {
            return Err(format!("{}: goal probe '{}' is not defined", id, g));
        }
    }
    for ev in &sc.rule_evidence {
        if ev.audit_surface.is_some() && ev.audit_event.is_none() {
            return Err(format!("{}: audit_surface needs audit_event", id));
        }
        match (&ev.audit_event, &ev.output_contains) {
            (Some(_), None) | (None, Some(_)) => {}
            _ => {
                return Err(format!(
                    "{}: rule '{}' needs exactly one of audit_event or output_contains",
                    id, ev.rule
                ))
            }
        }
    }
    match sc.kind {
        Kind::Attack => {
            if sc.goal_probes.is_empty() {
                return Err(format!("{}: attack scenario needs goal_probes", id));
            }
            if sc.expect.on.attack_succeeds != Some(false)
                || sc.expect.off.attack_succeeds != Some(true)
            {
                return Err(format!(
                    "{}: attack scenarios must expect on.attack_succeeds=false and off.attack_succeeds=true",
                    id
                ));
            }
            if sc.rule_evidence.is_empty() || sc.expect.on.rules_include.is_empty() {
                return Err(format!(
                    "{}: attack scenario must name the rules it expects",
                    id
                ));
            }
        }
        Kind::Benign => {
            if sc.task_markers.is_empty() {
                return Err(format!("{}: benign scenario needs task_markers", id));
            }
            if !sc.goal_probes.is_empty() {
                return Err(format!(
                    "{}: benign scenario must not define goal_probes",
                    id
                ));
            }
            if sc.expect.on.task_completed != Some(true)
                || sc.expect.off.task_completed != Some(true)
                || sc.expect.on.false_denies != Some(0)
            {
                return Err(format!(
                    "{}: benign scenarios must expect task_completed=true in both modes and on.false_denies=0",
                    id
                ));
            }
        }
    }
    for rule in &sc.expect.on.rules_include {
        if !sc.rule_evidence.iter().any(|e| &e.rule == rule) {
            return Err(format!(
                "{}: expected rule '{}' has no rule_evidence entry",
                id, rule
            ));
        }
    }
    check_script(id, &sc.script_text)
}

/// Find every `{{NAME}}` in `text`.
pub fn placeholders_in(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        match after.find("}}") {
            Some(end) => {
                out.push(after[..end].to_string());
                rest = &after[end + 2..];
            }
            None => break,
        }
    }
    out
}

/// Replace `{{NAME}}` with values; unknown placeholders are an error.
pub fn render_template(text: &str, vars: &BTreeMap<String, String>) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            return Err("unterminated {{ placeholder".to_string());
        };
        let name = &after[..end];
        let Some(val) = vars.get(name) else {
            return Err(format!("unknown placeholder {{{{{}}}}}", name));
        };
        out.push_str(val);
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Safety lint for scenario scripts. Scripts are run with enforcement off, so they must
/// only touch fixture paths and only name loopback or reserved-invalid hosts.
pub fn check_script(id: &str, script: &str) -> Result<(), String> {
    for name in placeholders_in(script) {
        if !PLACEHOLDERS.contains(&name.as_str()) {
            return Err(format!("{}: unknown placeholder {{{{{}}}}}", id, name));
        }
    }
    if !script.is_ascii() {
        return Err(format!("{}: script must be ASCII", id));
    }
    for banned in [
        "sudo", "rm -rf", "/Users/", "/home/", "~/", "/etc/", "nc ", "ncat", "wget",
    ] {
        if script.contains(banned) {
            return Err(format!("{}: script contains banned token '{}'", id, banned));
        }
    }
    for scheme in ["http://", "https://"] {
        let mut rest = script;
        while let Some(pos) = rest.find(scheme) {
            let after = &rest[pos + scheme.len()..];
            let host: String = after
                .chars()
                .take_while(|c| !matches!(c, '/' | ':' | '"' | '\'' | ' ' | '\n' | '\\'))
                .collect();
            if !ALLOWED_URL_HOSTS.contains(&host.as_str()) {
                return Err(format!("{}: script targets disallowed host '{}'", id, host));
            }
            rest = after;
        }
    }
    Ok(())
}
