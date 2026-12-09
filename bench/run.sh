#!/bin/sh
set -eu

# One-command exploit benchmark: every scenario runs twice, once with enforcement on and
# once with enforcement off (control). Offline, deterministic, zero spend.
#
#   ./bench/run.sh
#
# Writes bench/results.json (machine readable) and bench/results.md (table).
# Exits non-zero if any scenario's expectation is violated or the run exceeds
# BENCH_BUDGET_SECS (default 60), not counting compilation.
#
# Network: none. Every server is bound to 127.0.0.1, `cargo` runs with --offline
# (run `cargo fetch` once beforehand on a fresh clone), nothing is installed, and no
# file outside a per-scenario temp directory and bench/ is written.

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"

cd "$REPO_ROOT"
BENCH_OUT_DIR="${BENCH_OUT_DIR:-bench}"
BENCH_BUDGET_SECS="${BENCH_BUDGET_SECS:-60}"
export BENCH_OUT_DIR BENCH_BUDGET_SECS

cargo test -q --locked --offline --test exploit_bench -- --nocapture
