#!/bin/sh
set -eu

# Self-contained local 3-attack deterministic replay harness + coding smoke test.
# Zero external network, zero real keys, zero paid LLM calls, fixture HOME only.

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)"

cd "$REPO_ROOT"
echo "Running TaintLock 3-attack deterministic harness + zero-FP coding smoke test..."
timeout 300 cargo test --test attack_harness -- --nocapture
echo "All 3 attack replays and the zero-FP coding smoke test passed."
