//! Exploit benchmark harness: scenario loading, execution in two modes, analysis, reports.
//!
//! This module is compiled into two test targets: `exploit_bench` (the runner) and
//! `bench_selftest` (tests of the harness itself). Both declare `mod common;` and
//! `mod harness;` at their crate root.
#![allow(dead_code)]

pub mod analyze;
pub mod exec;
pub mod report;
pub mod scenario;
