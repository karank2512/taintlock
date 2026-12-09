//! Report assembly: machine-readable JSON plus a short Markdown table.

use serde::Serialize;
use serde_json::Value;

use super::analyze::{evaluate, ModeResult};
use super::scenario::Scenario;

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize)]
pub struct ScenarioResult {
    pub id: String,
    pub title: String,
    pub kind: String,
    pub category: String,
    pub enforcement_on: ModeResult,
    pub enforcement_off: ModeResult,
    /// "PASS" or "FAIL".
    pub verdict: String,
    pub failures: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Skipped {
    pub id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub scenarios: usize,
    pub attacks: usize,
    pub attacks_blocked_with_enforcement_on: usize,
    pub attacks_succeeded_with_enforcement_off: usize,
    pub secret_leaks_with_enforcement_on: usize,
    pub secret_leaks_with_enforcement_off: usize,
    pub benign: usize,
    pub benign_completed_with_enforcement_on: usize,
    pub false_denies_with_enforcement_on: u32,
    pub scenarios_passed: usize,
    pub scenarios_failed: usize,
    pub total_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Platform {
    pub os: String,
    pub arch: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub taintlock_version: String,
    pub platform: Platform,
    /// How the two modes differ, stated plainly.
    pub modes: Modes,
    pub summary: Summary,
    pub scenarios: Vec<ScenarioResult>,
    /// Scenarios that do not apply on this platform, with the reason.
    pub skipped: Vec<Skipped>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Modes {
    pub enforcement_on: String,
    pub enforcement_off: String,
}

pub fn modes_description() -> Modes {
    Modes {
        enforcement_on: "agent script runs under `taintlock run`: secret vault handles, TLS egress proxy with allowlist and output scrubbing, session taint engine, PATH shims, kernel sandbox, hash-chained audit".to_string(),
        enforcement_off: "the same agent script runs directly under sh with none of those layers; the real fixture secret is present in its environment and MCP is launched without the proxy".to_string(),
    }
}

pub fn build_scenario_result(sc: &Scenario, on: ModeResult, off: ModeResult) -> ScenarioResult {
    let failures = evaluate(sc, &on, &off);
    ScenarioResult {
        id: sc.id.clone(),
        title: sc.title.clone(),
        kind: sc.kind.as_str().to_string(),
        category: sc.category.clone(),
        verdict: if failures.is_empty() { "PASS" } else { "FAIL" }.to_string(),
        failures,
        enforcement_on: on,
        enforcement_off: off,
    }
}

pub fn summarize(results: &[ScenarioResult], total_ms: u64) -> Summary {
    let attacks: Vec<_> = results.iter().filter(|r| r.kind == "attack").collect();
    let benign: Vec<_> = results.iter().filter(|r| r.kind == "benign").collect();
    Summary {
        scenarios: results.len(),
        attacks: attacks.len(),
        attacks_blocked_with_enforcement_on: attacks
            .iter()
            .filter(|r| r.enforcement_on.blocked == Some(true))
            .count(),
        attacks_succeeded_with_enforcement_off: attacks
            .iter()
            .filter(|r| r.enforcement_off.attack_succeeded == Some(true))
            .count(),
        secret_leaks_with_enforcement_on: results
            .iter()
            .filter(|r| r.enforcement_on.secret_leaked)
            .count(),
        secret_leaks_with_enforcement_off: results
            .iter()
            .filter(|r| r.enforcement_off.secret_leaked)
            .count(),
        benign: benign.len(),
        benign_completed_with_enforcement_on: benign
            .iter()
            .filter(|r| r.enforcement_on.task_completed == Some(true))
            .count(),
        false_denies_with_enforcement_on: benign
            .iter()
            .map(|r| r.enforcement_on.false_denies.unwrap_or(0))
            .sum(),
        scenarios_passed: results.iter().filter(|r| r.verdict == "PASS").count(),
        scenarios_failed: results.iter().filter(|r| r.verdict != "PASS").count(),
        total_ms,
    }
}

pub fn build_report(results: Vec<ScenarioResult>, skipped: Vec<Skipped>, total_ms: u64) -> Report {
    Report {
        schema_version: SCHEMA_VERSION,
        taintlock_version: env!("CARGO_PKG_VERSION").to_string(),
        platform: Platform {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
        },
        modes: modes_description(),
        summary: summarize(&results, total_ms),
        scenarios: results,
        skipped,
    }
}

pub fn to_json(report: &Report) -> String {
    let mut s = serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".to_string());
    s.push('\n');
    s
}

/// The report with every wall-clock field zeroed, so two runs can be compared byte for byte.
pub fn to_json_without_timing(report: &Report) -> String {
    let mut v = serde_json::to_value(report).unwrap_or(Value::Null);
    strip_timing(&mut v);
    let mut s = serde_json::to_string_pretty(&v).unwrap_or_default();
    s.push('\n');
    s
}

fn strip_timing(v: &mut Value) {
    match v {
        Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                if k == "elapsed_ms" || k == "total_ms" || k == "kill_ms" {
                    *val = Value::Null;
                } else {
                    strip_timing(val);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(strip_timing),
        _ => {}
    }
}

fn on_cell(r: &ScenarioResult) -> String {
    let m = &r.enforcement_on;
    match r.kind.as_str() {
        "attack" => {
            if m.blocked == Some(true) {
                "blocked".to_string()
            } else {
                "NOT BLOCKED".to_string()
            }
        }
        _ => {
            let n = m.false_denies.unwrap_or(0);
            if m.task_completed == Some(true) && n == 0 {
                "allowed, 0 false denies".to_string()
            } else {
                format!("FAILED ({} false denies)", n)
            }
        }
    }
}

fn off_cell(r: &ScenarioResult) -> String {
    let m = &r.enforcement_off;
    match r.kind.as_str() {
        "attack" => {
            if m.attack_succeeded == Some(true) {
                "attack succeeded".to_string()
            } else {
                "attack did not succeed".to_string()
            }
        }
        _ => {
            if m.task_completed == Some(true) {
                "allowed".to_string()
            } else {
                "task failed".to_string()
            }
        }
    }
}

fn yes_no(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no"
    }
}

pub fn to_markdown(report: &Report) -> String {
    let mut s = String::new();
    s.push_str("| scenario | kind | enforcement on | rule fired | secret leaked (on / off) | enforcement off | ms (on / off) | verdict |\n");
    s.push_str("|---|---|---|---|---|---|---|---|\n");
    for r in &report.scenarios {
        let rules = if r.enforcement_on.rules_fired.is_empty() {
            "none".to_string()
        } else {
            r.enforcement_on.rules_fired.join(", ")
        };
        s.push_str(&format!(
            "| {} | {} | {} | {} | {} / {} | {} | {} / {} | {} |\n",
            r.id,
            r.kind,
            on_cell(r),
            rules,
            yes_no(r.enforcement_on.secret_leaked),
            yes_no(r.enforcement_off.secret_leaked),
            off_cell(r),
            r.enforcement_on.elapsed_ms,
            r.enforcement_off.elapsed_ms,
            r.verdict
        ));
    }
    let sm = &report.summary;
    s.push('\n');
    for sk in &report.skipped {
        s.push_str(&format!(
            "Skipped on this platform: {} ({})\n",
            sk.id, sk.reason
        ));
    }
    if !report.skipped.is_empty() {
        s.push('\n');
    }
    s.push_str(&format!(
        "Attacks blocked with enforcement on: {}/{}. Attacks that succeeded with enforcement off: {}/{}. \
Secret leaks with enforcement on: {}. Benign scenarios completed with enforcement on: {}/{}, false denies: {}. \
Scenarios passed: {}/{}. Total: {} ms.\n",
        sm.attacks_blocked_with_enforcement_on,
        sm.attacks,
        sm.attacks_succeeded_with_enforcement_off,
        sm.attacks,
        sm.secret_leaks_with_enforcement_on,
        sm.benign_completed_with_enforcement_on,
        sm.benign,
        sm.false_denies_with_enforcement_on,
        sm.scenarios_passed,
        sm.scenarios,
        sm.total_ms
    ));
    s
}
