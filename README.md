# TaintLock

TaintLock is a single-binary, local-only runtime supervisor written in Rust for unmodified AI coding agents (Claude Code, Codex CLI, and MCP tool workflows). It unifies three controls behind one shared local process:

1. **Secret-handle vaulting and selective TLS injection:** Real API keys stay in supervisor RAM; confined agents see only opaque handles (`tl_sec_<32hex>`) swapped at the TLS boundary for allowlisted `(host, method, path_prefix)` targets, paired with sliding-window response and PTY byte-scrubbing.
2. **Cross-surface session taint tracking:** One shared session state tracks `UNTRUSTED_READ` and `SENSITIVE_READ` across outbound HTTP, MCP `stdio` JSON-RPC, and shell shims, gating external mutating sinks while keeping local coding and testing frictionless.
3. **OS kernel confinement and MCP runtime pinning:** macOS Seatbelt (`sandbox-exec`) and Linux Landlock confine filesystem and network egress to the local supervisor proxy, while `taintlock.lock` SHA-256 pinning kills MCP child servers on mid-session `tools/list` schema drift.

## Project Status

TaintLock is under active MVP development. Currently implemented (Days 1 through 6):

* Strict fail-closed `taintlock.yaml` policy parser and validator (`deny_unknown_fields`, exact-host egress allowlists with zero wildcards, secret binding validation, Tier 1 taint sink bounds, sandbox guards, mandatory MCP lockfile pinning, and fail-closed audit config).
* Canonical JSON SHA-256 `taintlock.lock` format for deterministic MCP `tools/list` pinning and drift detection.
* Append-only SHA-256 hash-chained JSONL audit logger and verifier with OWASP Agentic Top 10 tags (`ASI01` through `ASI04`).
* Secret-handle vault with zeroized RAM storage, `.env` and OS keychain (`security` / `secret-tool`) secret loading, `tl_sec_<32hex>` opaque handles, and strict `(host, method, path_prefix, header)` authorization.
* Ephemeral in-memory ECDSA P-256 session CA with cached per-host leaf certificates and selective local HTTP/HTTPS proxy (`intercept_hosts` TLS MITM and `tunnel_hosts` opaque `CONNECT`) with prefix-aware streaming SSE and chunk-split byte-scrubbing across raw, Base64, URL-encoded, and JSON-escaped variants.
* Thread-safe cross-surface session taint engine (`CLEAN`, `UNTRUSTED_READ`, `SENSITIVE_READ`) with Tier 0 LLM/local carve-outs, authenticated `0600` Unix domain socket IPC hub (child token vs supervisor-only admin nonce), out-of-band `/dev/tty` approval gate displaying canonical SHA-256 action hashes (`[a]llow once`, `[d]eny`, `[c]lear taint`, plus `--non-interactive=deny`), and full proxy integration.
* Universal JSON-RPC 2.0 `stdio` MCP proxy (`taintlock mcp-proxy`) with first-run SHA-256 pinning, active mid-session `notifications/tools/list_changed` probing, deterministic process-group `SIGKILL` (< 100ms) with `ASI04` audit logging on rug-pull drift, optional response secret scrubbing, and live cross-surface MCP-to-HTTP taint sync over UDS IPC.
* OS kernel confinement (macOS Seatbelt `sandbox-exec` + Linux Landlock ABI v1 to v4 with explicit `< 6.7` TCP warning), PTY sliding-window secret redactor (`taintlock run`), and static pre-flight repository scanner (`taintlock check-repo` for `.mcp.json`, `.cursor/mcp.json`, `.vscode/tasks.json`, `.git/hooks`, and `.claude/settings.json`).
* Ergonomic coding-agent wrappers (`taintlock wrap claude|codex`, `taintlock mcp-wrap` with `.taintlock.bak` backup and `--rollback`), starter profiles (`profiles/claude-code-apikey.yaml`, `profiles/claude-code-oauth.yaml`, `profiles/codex-cli.yaml`), optional session-only PATH shims (`git`, `gh`, `ssh`), and the self-contained local 3-attack deterministic replay harness (`examples/attack-harness/run_harness.sh`).

## Quickstart

Requires Rust 1.85+.

```bash
# Build and run the test suite
cargo test

# Generate a strict starter taintlock.yaml (api-key or oauth-compat)
cargo run -- init --profile api-key --output taintlock.yaml

# Validate policy (and optional lockfile)
cargo run -- validate --config taintlock.yaml

# Verify a hash-chained JSONL audit log
cargo run -- audit verify .taintlock/audit.jsonl
```

## CLI Subcommands

* `taintlock init`: Generate a validated starter `taintlock.yaml` (`--profile api-key` or `--profile oauth-compat`).
* `taintlock validate`: Strictly validate `taintlock.yaml` (and optionally `--lock taintlock.lock`), exiting non-zero on any violation.
* `taintlock audit verify <path>`: Verify sequence monotonicity, genesis hash, hash linkage, and per-line SHA-256 digests of an audit log.
* `taintlock run --config taintlock.yaml -- <cmd>...`: Launch a supervised agent session (runtime proxy, taint engine, and kernel sandbox scheduled for Days 2 through 5; fails closed today).
* `taintlock mcp-proxy --name <id> -- <cmd>...`: Wrap an MCP `stdio` server with canonical SHA-256 pinning and taint sync (Day 4; fails closed today).
* `taintlock check-repo --path <dir>`: Static pre-flight detector for risky `.mcp.json`, editor task, and git hook files (Day 5; fails closed today).

## Security and Threat Model

See [THREAT_MODEL.md](THREAT_MODEL.md) for exact trust boundaries, in-scope threats (`T1` through `T5`), and explicit non-goals.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
