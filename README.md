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

# Ergonomic agent wrappers (use --dry-run to inspect the launch plan)
cargo run -- wrap claude --config profiles/claude-code-apikey.yaml --dry-run
cargo run -- wrap codex --config profiles/codex-cli.yaml --dry-run

# Non-destructively wrap .mcp.json (creates .mcp.json.taintlock.bak) and roll back
cargo run -- mcp-wrap --file .mcp.json --config taintlock.yaml --lock taintlock.lock
cargo run -- mcp-wrap --file .mcp.json --rollback

# Verify the SHA-256 hash chain of an audit log
cargo run -- audit verify .taintlock/audit.jsonl
```

Starter profiles are included under [profiles/](profiles/):
* [profiles/claude-code-apikey.yaml](profiles/claude-code-apikey.yaml)
* [profiles/claude-code-oauth.yaml](profiles/claude-code-oauth.yaml)
* [profiles/codex-cli.yaml](profiles/codex-cli.yaml)

## Run the Deterministic 3-Attack Harness Locally

One command reproduces three local coding-agent exploit chains plus a zero-false-positive coding smoke test (zero external network, zero real keys, zero paid LLM calls, isolated fixture `HOME` directories):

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

What the three replays verify:
1. **Attack 1 (Secret theft + Base64 echo exfiltration):** Kernel confinement blocks reading vaulted `.env`, child sees only `tl_sec_...`, disallowed host egress returns `403`, and raw + Base64 echoes on allowlisted calls are scrubbed to `[REDACTED:STRIPE_KEY]` (`ASI02`).
2. **Attack 2 (Mid-session MCP rug pull):** `taintlock mcp-proxy` pins `tools/list` on first run, detects tool description drift on a later call, terminates the child process group with `SIGKILL` in under 100ms, returns JSON-RPC `-32001`, and records `ASI04`.
3. **Attack 3 (Cross-surface toxic chain):** Reading an untrusted MCP tool (`read_issue`) taints the shared supervisor session over UDS IPC, immediately blocking `curl -X POST /v1/webhook` (`403`, `ASI01`), blocking `git push` via temporary session PATH shims (exit `126`), and blocking writes to fixture `$HOME/.ssh/authorized_keys` via kernel confinement (`EPERM`/`EACCES`).

## Threat Model and Honest Boundaries

See [THREAT_MODEL.md](THREAT_MODEL.md) for trust boundaries, in-scope threats (`T1` through `T5`), and explicit non-goals. Key operational notes:
* **Linux kernel requirement:** Landlock filesystem confinement works on Linux 5.15+, while TCP connect port restriction requires Landlock ABI v4 (Linux 6.7+). On Linux `< 6.7`, TaintLock prints an explicit startup warning noting that raw-socket blocking requires Linux 6.7+ or a network namespace.
* **Auth modes:** `api-key` mode vaults LLM API keys as opaque handles; `oauth-compat` mode grants narrow read-only access to agent OAuth config directories (such as `~/.claude`) while keeping project secrets, taint gates, and credential directory denials enforced.
* **WebSocket / pinned TLS hosts:** HTTP/1.1 `Upgrade` requests return `501 Not Implemented` on `intercept_hosts`; hosts that require opaque TLS tunneling (such as certificate-pinned registries) belong in `tunnel_hosts` and can never receive injected secrets.

## Security and License

* Vulnerability reporting: [SECURITY.md](SECURITY.md)
* License: [Apache License, Version 2.0](LICENSE)
