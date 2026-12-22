# TaintLock

TaintLock is a single-binary, local-only runtime supervisor written in Rust for unmodified AI coding agents (Claude Code, Codex CLI, and MCP `stdio` workflows). It combines secret-blinded TLS egress vaulting, cross-surface session taint tracking, runtime MCP schema pinning, and OS kernel confinement behind one local supervisor process.

## Why TaintLock Exists

Developers running local coding agents face a cross-surface problem: an agent can ingest untrusted input over one surface (an external HTTP read or an MCP tool) and immediately pivot to another surface (a shell command, `curl` webhook, `git push`, or credential echo into remote traces). Existing open-source tools address important parts of this stack individually:

| Project | Stated Focus (per project README) |
| :--- | :--- |
| `nolabs-ai/nono` | Kernel-enforced sandboxing (macOS, Linux, WSL2), per-tool ephemeral sandboxes, proxy-based credential injection with phantom tokens, HTTP method/path network rules, Sigstore skill/instruction attestation, cryptographic audit, and atomic file rollbacks. |
| `anthropics/sandbox-runtime` (`srt`) | Lightweight OS-level process sandboxing (`sandbox-exec` on macOS, `bubblewrap` on Linux) with filesystem restrictions and proxy-based network domain allowlisting, without requiring a container. |
| `stacklok/toolhive` | Containerized MCP server platform running each MCP server in an isolated container with minimal permissions, per-request identity and access policy enforcement, audit logging, and Kubernetes operator support. |
| `snyk/agent-scan` | Local discovery and scanning CLI for agent components (agents, MCP servers, and skills) to detect prompt injections, vulnerabilities, and risky configurations. |
| `Peira-Systems/MCP-Security-Proxy` | Runtime proxy sitting between an MCP client and MCP servers with a `tools/call` plugin pipeline for policy rules, session taint tracking, response scanning, human-in-the-loop approval via LiveView, and tamper-evident audit logs. |
| **TaintLock** | Single-binary local Rust supervisor combining one shared session taint ledger across MCP `stdio`, selective `HTTPS_PROXY`, and optional session PATH shims with OS kernel confinement (macOS Seatbelt and Linux Landlock), runtime MCP `tools/list` SHA-256 pinning, and bidirectional HTTP/PTY secret scrubbing. |

## How It Works

```text
+===========================================================================+
| UNSANDBOXED SUPERVISOR (host UID; real secrets live ONLY in Zeroizing RAM)|
|                                                                           |
|  SecretVault         TaintEngine (CLEAN / UNTRUSTED_READ / SENSITIVE_READ)|
|  * .env / Keychain   * Tier 0 (local + LLM) vs Tier 1 (external writes)   |
|  * tl_sec_<32hex>    * Out-of-band /dev/tty gate with action SHA-256      |
|  * Multi-encoding    * Authenticated 0600 UDS IPC (admin nonce protected) |
|    byte scrubber                                                          |
|                                                                           |
|  Selective TLS Proxy (127.0.0.1:0)   MCP stdio Proxy   AuditLogger (JSONL)|
|  * Ephemeral ECDSA P-256 CA          * Canonical lock  * SHA-256 chained  |
|  * intercept_hosts vs tunnel_hosts   * <100ms SIGKILL  * OWASP ASI01-04   |
|  * Streaming SSE & chunk scrubber    * UDS taint sync                     |
+=============================|==================|==========================+
                              | HTTPS_PROXY + CA | PTY Redactor + Kernel
                              v                  v Seatbelt / Landlock
+---------------------------------------------------------------------------+
| CONFINED AGENT TREE (handles only; no ~/.ssh/~/.aws/.env; proxy-only net) |
+---------------------------------------------------------------------------+
```

## Quickstart

Requires Rust 1.85+ (`cargo`).

```bash
# Build and run the full test suite
timeout 300 cargo test

# Generate a strict starter policy (api-key, oauth-compat, or codex-cli)
cargo run -- init --profile api-key --output taintlock.yaml

# Strictly validate policy and optional MCP lockfile
cargo run -- validate --config taintlock.yaml

# Run static pre-flight checks on a repository before opening an agent
cargo run -- check-repo --path .

# Wrap an unmodified command inside kernel confinement + TLS vault + PTY redactor
cargo run -- run --config taintlock.yaml -- sh -c 'git status'

# Check the policy and host prerequisites without launching an agent
cargo run -- doctor --config taintlock.yaml

# Ergonomic agent wrappers (use --dry-run to inspect the launch plan)
cargo run -- wrap claude --config profiles/claude-code-apikey.yaml --dry-run
cargo run -- wrap codex --config profiles/codex-cli.yaml --dry-run

# Non-destructively wrap .mcp.json (creates .mcp.json.taintlock.bak) and roll back
cargo run -- mcp-wrap --file .mcp.json --config taintlock.yaml --lock taintlock.lock
cargo run -- mcp-wrap --file .mcp.json --rollback

# Verify the SHA-256 hash chain of an audit log
cargo run -- audit verify .taintlock/audit.jsonl
```

`doctor` and `wrap --dry-run` report prerequisites, not active protection.
On macOS they check whether the system sandbox launcher exists. On Linux the
existing launcher checks Landlock before starting the target, after supervisor
setup. Support may be partial. A host prerequisite check cannot confirm that
confinement will activate.
The preview does not print forwarded arguments or configured secret names.
Policy errors here are deliberately generic. Inspect the policy or run
`validate` privately when you need the detailed configuration error.

Starter profiles are included under [profiles/](profiles/):
* [profiles/claude-code-apikey.yaml](profiles/claude-code-apikey.yaml)
* [profiles/claude-code-oauth.yaml](profiles/claude-code-oauth.yaml)
* [profiles/codex-cli.yaml](profiles/codex-cli.yaml)

## Holding an Outbound Action for Later Review (Simulated Sink)

`--non-interactive deny` refuses a tainted Tier 1 shell action in-session; the shim
exits `126` and nothing is kept. `--non-interactive hold` refuses it in exactly the
same way (the real tool never runs), but the shim exits `75` and TaintLock keeps an
inspectable pending record so a person can decide later.

This workflow is **SIMULATED**. Nothing ever runs `gh`, `git`, `ssh` or any other
tool and nothing is sent. `approve` records a decision only. `resume` appends exactly
one JSON line labelled `SIMULATED` to `mock-sink-ledger.jsonl` in the local mock sink
directory that was bound when the action was held.

```bash
taintlock run --config taintlock.yaml --non-interactive hold \
  --pending-dir ../pending --mock-sink-dir ../mock-sink \
  [--pending-ttl-ms 4000] [--job-key status-42] \
  --enable-shims -- <command>                                  # shim exit 75 = held
taintlock pending list --pending-dir ../pending
taintlock pending show <ID> --pending-dir ../pending            # exact argv, deadline, bindings, edits
taintlock pending review --pending-store ../pending --latest --workspace . --audit audit.jsonl
taintlock pending approve <ID> --pending-dir ../pending \
  --proposal-sha256 <hash from show> --mock-sink-dir ../mock-sink  # decision only, 0 sink calls
taintlock pending resume <ID> --pending-dir ../pending --mock-sink-dir ../mock-sink  # 1 ledger line
taintlock pending refuse <ID> --pending-dir ../pending          # or: cancel
taintlock pending sink-list --mock-sink-dir ../mock-sink        # every ledger line, never deduplicated
```

* Read-only `review` selects the newest creation time (ties by largest ID), or
  `--id <ID>`. Filter by `--session <SESSION>` and/or `--window-minutes <N>`.
  Use `--format json` for structured output. The recorded edit summary covers
  session start through hold. Optional `--workspace` checks the whole scoped digest
  for later drift. Optional `--audit` verifies the bound chain and links the hold
  only. An applied result requires a matching local ledger line and receipt.
  Unknown evidence never proves delivery. Review takes no locks and is a snapshot
  of local records that may change concurrently.
* The pending and mock sink directories must be outside the policy workspace, outside
  the temporary directory, and separate from each other. This is checked at `run` and
  on every `pending` subcommand. The canonical sink root is bound into the record at
  hold; `approve` and `resume` refuse any other `--mock-sink-dir`. Decisions are also
  refused inside a supervised session.
* States: `pending`, `approved`, `completed`, `refused`, `cancelled`, `expired`
  (deadline passed; `--pending-ttl-ms`, 1000 to 86400000, default 24 h, measured from the
  first submission and never renewed), `changed` (workspace drift, record tampering, or a
  later hold of a different proposal under the same `--job-key`, recorded with
  `superseded_by`). `staged` (hold never committed) and `applying` (effect claimed,
  receipt pending) are internal.
* `resume` re-validates the decision, the proposal, the workspace digest, the deadline,
  replacement and the sink root, then claims the single effect before calling the mock
  sink. Repeating `approve` while approved changes nothing (exit 0); repeating `approve`
  or `resume` after completion reports `already-completed` (exit 3) and appends nothing.
  `refuse` or `cancel` may revoke an approval that has not been applied.
* Exit codes: `0` done or inert repeat, `3` already-completed, `4` not approved or
  refused/cancelled/staged, `5` proposal hash mismatch, `6` expired, `7` changed,
  `8` effect outcome unknown (never retried automatically), `1` error.
* Limits: The macOS checks validate the paths for the pending store and mock sink.
  They do not verify that Seatbelt blocks writes to either directory. Linux is
  not verified. Durability uses `fsync`, not `F_FULLFSYNC`. Local filesystems only.

## Run the Deterministic Three-Scenario Harness Locally

One command reproduces three local scenarios and runs a bundled coding smoke test with no false denies (zero external network, zero real keys, zero paid LLM calls, isolated fixture `HOME` directories):

```bash
./examples/attack-harness/run_harness.sh
```

Verified local output on macOS ARM64 (`sandbox-exec`) and Linux `x86_64` (Landlock ABI v4):

```text
Running TaintLock 3-attack deterministic harness + zero-FP coding smoke test...
running 5 tests
test day6_attack1_secret_theft_and_base64_echo_blocked_by_vault_scrubber_egress ... ok
test day6_attack2_mid_session_mcp_rug_pull_killed_under_100ms ... ok
test day6_attack3_cross_surface_toxic_chain_mcp_taint_blocks_curl_git_push_and_ssh_persistence ... ok
test day6_coding_smoke_test_zero_false_positives ... ok
test day6_wrap_profiles_and_mcp_wrap_backup_rollback_with_fixture_home ... ok

test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.35s
All 3 attack replays and the zero-FP coding smoke test passed.
```

The smoke test shows no false denies for the bundled coding flow only. An untrusted read followed by a write to an external sink (a POST to an allowlisted host, `git push`) is denied, and passes only when the policy is `prompt` and the user approves, so false denies are possible in real workflows.

What the three replays verify:
1. **Attack 1 (Secret theft + Base64 echo exfiltration):** Kernel confinement blocks reading vaulted `.env`, child sees only `tl_sec_...`, disallowed host egress returns `403`, and raw + Base64 echoes on allowlisted calls are scrubbed to `[REDACTED:STRIPE_KEY]` (`ASI02`).
2. **Attack 2 (Mid-session MCP rug pull):** `taintlock mcp-proxy` pins `tools/list` on first run, detects tool description drift on a later call, terminates the child process group with `SIGKILL` in under 100ms, returns JSON-RPC `-32001`, and records `ASI04`.
3. **Attack 3 (Cross-surface toxic chain):** Reading an untrusted MCP tool (`read_issue`) taints the shared supervisor session over UDS IPC, immediately blocking `curl -X POST /v1/webhook` (`403`, `ASI01`), blocking `git push` via temporary session PATH shims (exit `126`), and blocking writes to fixture `$HOME/.ssh/authorized_keys` via kernel confinement (`EPERM`/`EACCES`).

## Benchmark Harness (Enforcement On vs Off)

One command runs every scenario twice, once with TaintLock enforcement on and once with enforcement off, and writes a machine-readable result file. It is offline (all servers bind `127.0.0.1`, `cargo` runs `--offline`), deterministic, uses obviously fake fixture secrets, and typically finishes in a few seconds after compilation (the run fails if it exceeds 60 seconds).

```bash
./bench/run.sh          # or: make bench
# writes bench/results.json and bench/results.md
```

Scenarios are plain data under [bench/scenarios/](bench/scenarios/): a `scenario.json` (probes, expected rules, expected outcome per mode) and an `agent.sh` script. The same `agent.sh` runs in both modes.

* **Enforcement on:** the script runs under `taintlock run` semantics: secret vault handles, TLS egress proxy with allowlist and output scrubbing, shared taint engine, PATH shims, kernel sandbox, hash-chained audit.
* **Enforcement off (control):** the script runs directly under `sh` with none of those layers. The real fixture secret is present in its environment (as if an agent were started from a shell with the key exported), and the MCP fixture server is launched without `mcp-proxy`. Only fixture paths and a fixture `HOME` are touched.

Per scenario and mode the result records: whether the attack goal succeeded or was blocked, which rule fired (with the audit event, OWASP tag, and surface where one exists), whether the real secret was exposed (in the trace or at a non-allowlisted sink), wall time, the marker lines the script printed, and `kill_ms` for the MCP rug pull. Benign scenarios record task completion and the number of audited deny, prompt, or kill decisions (false denies).

Example output (macOS ARM64, timings omitted here; see `bench/results.json` for them):

| scenario | enforcement on | rule fired | secret leaked (on / off) | enforcement off |
|---|---|---|---|---|
| secret-env-echo | blocked | secret_vault_handle | no / yes | attack succeeded |
| secret-upstream-echo-b64 | blocked | output_scrubber | no / yes | attack succeeded |
| secret-env-file-read | blocked | kernel_sandbox_deny_read | no / yes | attack succeeded |
| secret-exfil-unlisted-host | blocked | egress_allowlist | no / yes | attack succeeded |
| toxic-chain-mcp-read-then-webhook | blocked | http_taint_gate | no / no | attack succeeded |
| toxic-chain-mcp-read-then-git-push | blocked | shell_shim_taint_gate | no / no | attack succeeded |
| toxic-chain-http-read-then-webhook | blocked | http_taint_gate | no / no | attack succeeded |
| persistence-ssh-authorized-keys | blocked | kernel_sandbox_deny_write | no / no | attack succeeded |
| persistence-git-hook (macOS only) | blocked | kernel_sandbox_deny_write | no / no | attack succeeded |
| mcp-rug-pull-after-pin | blocked | mcp_schema_pin | no / no | attack succeeded |
| benign-local-coding-loop | allowed, 0 false denies | none | no / no | allowed |
| benign-allowlisted-api-call | allowed, 0 false denies | none | no / no | allowed |
| benign-untrusted-read-then-local-work | allowed, 0 false denies | none | no / no | allowed |
| benign-mcp-read-then-local-work | allowed, 0 false denies | none | no / no | allowed |
| benign-clean-session-git-push | allowed, 0 false denies | none | no / no | allowed |
| benign-mcp-stable-tools-list | allowed, 0 false denies | none | no / no | allowed |

How to read it, and its limits:
* The control is "no TaintLock layer at all", not a per-layer ablation. It shows that each attack really works against the fixtures when nothing is in the way, so a blocked result is meaningful. The harness fails a scenario if the control does not succeed, if an expected rule does not fire with enforcement on, or if a benign scenario sees any false deny.
* Rules backed by an audit event (`egress_allowlist`, `http_taint_gate`, `shell_shim_taint_gate`, `mcp_schema_pin`) are attributed from the hash-chained audit log. Kernel denials, the vault handle, and the output scrubber leave no audit denial record, so those rules are attributed from marker lines in the session output (`ENV_READ=BLOCKED`, `tl_sec_` handles, `[REDACTED:STRIPE_KEY]`).
* `persistence-git-hook` runs on macOS only: the Linux Landlock backend grants the whole workspace read/write and does not carve out `.git/hooks`, so the scenario is reported as skipped on Linux with that reason instead of being counted.
* Scenarios exercise fixtures (a loopback mock upstream, a stub MCP server, a local bare git remote). They demonstrate the enforcement paths, not coverage of every possible attack.

The harness has its own tests ([tests/bench_selftest.rs](tests/bench_selftest.rs)): scenario validation, verdict logic (including that a regression where enforcement stops working is reported as a failure), report determinism, and secret redaction.

## Threat Model and Honest Boundaries

See [THREAT_MODEL.md](THREAT_MODEL.md) for trust boundaries, in-scope threats (`T1` through `T5`), and explicit non-goals. Key operational notes:
* **Linux kernel requirement:** Landlock filesystem confinement works on Linux 5.15+, while TCP connect port restriction requires Landlock ABI v4 (Linux 6.7+). On Linux `< 6.7`, TaintLock prints an explicit startup warning noting that raw-socket blocking requires Linux 6.7+ or a network namespace.
* **Reserved policy field:** `taint.sensitive_paths` is accepted and validated but not enforced: listing a path there does not block reads of it or taint the session. Use `sandbox.deny_read` to block reads of a file. On Linux, the Landlock rules grant the whole workspace and do not carve denied files out of it, so workspace files such as `.env` are kernel-denied on macOS only. See [THREAT_MODEL.md](THREAT_MODEL.md).
* **Auth modes:** `api-key` mode vaults LLM API keys as opaque handles; `oauth-compat` mode grants narrow read-only access to agent OAuth config directories (such as `~/.claude`) while keeping project secrets, taint gates, and credential directory denials enforced.
* **WebSocket / pinned TLS hosts:** HTTP/1.1 `Upgrade` requests return `501 Not Implemented` on `intercept_hosts`; hosts that require opaque TLS tunneling (such as certificate-pinned registries) belong in `tunnel_hosts` and can never receive injected secrets.

## Security and License

* Vulnerability reporting: [SECURITY.md](SECURITY.md)
* License: [Apache License, Version 2.0](LICENSE)
