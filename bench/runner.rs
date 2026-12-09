//! `cargo test --test exploit_bench`: run every scenario with enforcement on and off,
//! write results.json and results.md, and exit non-zero if any expectation is violated.
//!
//! Environment:
//!   BENCH_OUT_DIR       output directory (default: target/bench)
//!   BENCH_BUDGET_SECS   fail if the whole run takes longer (default: 60)
//!   BENCH_ONLY          comma-separated scenario ids to run (default: all)

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

#[path = "../tests/common/mod.rs"]
mod common;
mod harness;

use harness::analyze::{analyze, Mode};
use harness::exec::{run_observed, FAKE_SECRET};
use harness::report::{build_report, build_scenario_result, to_json, to_markdown, Skipped};
use harness::scenario::load_scenarios;

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> ExitCode {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let tl_bin = PathBuf::from(env!("CARGO_BIN_EXE_taintlock"));
    let out_dir = std::env::var_os("BENCH_OUT_DIR")
        .map(PathBuf::from)
        .map(|p| if p.is_absolute() { p } else { root.join(p) })
        .unwrap_or_else(|| root.join("target/bench"));
    let budget = std::env::var("BENCH_BUDGET_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(60);
    let only: Option<Vec<String>> = std::env::var("BENCH_ONLY")
        .ok()
        .map(|v| v.split(',').map(|s| s.trim().to_string()).collect());

    let scenarios = match load_scenarios(&root.join("bench/scenarios")) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("bench: cannot load scenarios: {}", e);
            return ExitCode::from(2);
        }
    };

    let started = Instant::now();
    let mut results = Vec::new();
    let mut skipped = Vec::new();
    for sc in scenarios
        .iter()
        .filter(|s| only.as_ref().is_none_or(|o| o.contains(&s.id)))
    {
        if !sc.applies_on(std::env::consts::OS) {
            skipped.push(Skipped {
                id: sc.id.clone(),
                reason: sc.only_on_reason.clone().unwrap_or_default(),
            });
            eprintln!("bench: {:<45} SKIP", sc.id);
            continue;
        }
        let mut modes = Vec::new();
        for mode in [Mode::On, Mode::Off] {
            match run_observed(sc, mode, &tl_bin).await {
                Ok(obs) => modes.push(analyze(sc, mode, FAKE_SECRET, &obs)),
                Err(e) => {
                    eprintln!(
                        "bench: scenario {} ({}) errored: {}",
                        sc.id,
                        mode.label(),
                        e
                    );
                    return ExitCode::from(2);
                }
            }
        }
        let off = modes.pop().expect("off result");
        let on = modes.pop().expect("on result");
        let r = build_scenario_result(sc, on, off);
        eprintln!("bench: {:<45} {}", r.id, r.verdict);
        results.push(r);
    }
    let total_ms = started.elapsed().as_millis() as u64;
    let report = build_report(results, skipped, total_ms);

    if let Err(e) = std::fs::create_dir_all(&out_dir)
        .and_then(|_| std::fs::write(out_dir.join("results.json"), to_json(&report)))
        .and_then(|_| std::fs::write(out_dir.join("results.md"), to_markdown(&report)))
    {
        eprintln!(
            "bench: cannot write results to {}: {}",
            out_dir.display(),
            e
        );
        return ExitCode::from(2);
    }

    println!("{}", to_markdown(&report));
    println!("results: {}", out_dir.join("results.json").display());

    let mut failed = false;
    for r in report.scenarios.iter().filter(|r| r.verdict != "PASS") {
        failed = true;
        eprintln!("bench: FAIL {}", r.id);
        for f in &r.failures {
            eprintln!("    {}", f);
        }
    }
    if Duration::from_millis(total_ms) > Duration::from_secs(budget) {
        eprintln!("bench: over time budget: {} ms > {} s", total_ms, budget);
        failed = true;
    }
    if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
