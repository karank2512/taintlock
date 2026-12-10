# TaintLock Threat Model

This document defines the trust boundaries, in-scope threats, enforcement controls, and explicit non-goals for TaintLock. TaintLock follows a fail-closed design: malformed policies, wildcard egress allowlists, unpinned MCP servers, or tampered audit logs terminate with a non-zero exit code rather than falling back to permissive execution.

## 1. Trust Boundaries

TaintLock separates execution into two privilege domains on the developer's local workstation:

1. **Unsandboxed Supervisor (`taintlock`)**
   * Runs under the developer's host UID.
   * Exclusively holds real API keys and secrets in RAM (loaded from macOS Keychain, Linux Secret Service, or an out-of-sandbox `.env` file).
   * Owns the ephemeral per-session TLS CA, selective TLS MITM proxy (`127.0.0.1:<ephemeral>`), shared in-memory session taint state machine, authenticated Unix domain socket IPC hub, MCP `stdio` JSON-RPC proxy, PTY byte-scrubber, and append-only hash-chained JSONL audit ledger.
   * Exposes an out-of-band `/dev/tty` approval gate and a supervisor-only taint-clear control that the confined child cannot invoke.
2. **Confined Coding Agent Tree**
   * Runs unmodified coding agents (such as Claude Code or Codex CLI), their subshells, and child tool invocations inside OS kernel confinement (macOS Seatbelt `sandbox-exec` or Linux Landlock).
   * Receives only opaque session-bound secret handles (`tl_sec_<32hex>`) in environment variables, never real secret bytes.
   * Trusts the ephemeral session CA strictly through child process environment variables (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `CARGO_HTTP_CAINFO`) without modifying the host system trust store.
   * Has all direct outbound TCP/UDP sockets blocked by the kernel except loopback traffic to the supervisor proxy and IPC socket.

## 2. In-Scope Threats

TaintLock is designed to mitigate five concrete local coding-agent attack classes:

### T1: Indirect Prompt Injection Leading to Secret Exfiltration (OWASP ASI01, ASI02)
* **Attack:** Untrusted content from a web page, GitHub issue, repository README, or MCP tool output instructs the coding agent to read `.env` or dump environment variables and exfiltrate them over `curl`, Python/Node HTTP clients, or an MCP tool.
* **Controls:**
  * Real secret bytes never enter the agent's environment or filesystem view; handles are substituted strictly at the TLS boundary only when `(host, method, path_prefix)` matches `taintlock.yaml`.
  * Strict egress allowlisting forbids wildcards (`*`, `*.domain`, `0.0.0.0/0`), unknown hosts, and raw direct sockets.
  * Kernel confinement denies reads of `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.netrc`, and vaulted `.env` files.

### T2: Credential Leakage into LLM Context and Remote Traces (OWASP ASI02)
* **Attack:** A tool, HTTP upstream, or shell command echoes a vaulted API key into stdout, stderr, or an HTTP response body, which the agent then forwards into LLM prompts or cloud telemetry traces.
* **Controls:**
  * Every LLM host listed in `egress.llm_hosts` must be in `egress.intercept_hosts` so response and request payloads pass through TaintLock's proxy.
  * Bidirectional sliding-window byte-scrubbing on HTTP responses and child PTY streams redacts raw, standard Base64, URL-safe Base64, URL-encoded, and JSON-escaped encodings of vaulted secrets across arbitrary chunk boundaries.

### T3: Cross-Surface Toxic Tool Chaining (OWASP ASI01, ASI03)
* **Attack:** The agent ingests untrusted data on one surface (such as an MCP `stdio` tool or an external HTTP GET) and then invokes a state-mutating sink on another surface (such as `curl -X POST` to a webhook, `git push`, `gh`, or a mutating MCP tool).
* **Controls:**
  * One shared in-memory taint ledger tracks `UNTRUSTED_READ` and `SENSITIVE_READ` across HTTP, MCP, and shell surfaces.
  * Tier 0 local coding operations (local builds, tests, workspace edits, read-only `git status`/`diff`, and secret-scrubbed LLM inference) remain allowed to avoid taint fatigue.
  * Tier 1 external mutating sinks can only be configured as `deny` or `prompt` after `UNTRUSTED_READ` (policy validation forbids `allow`), requiring out-of-band human confirmation displaying the action diff and SHA-256 action hash.
  * Confined child processes cannot clear taint without the supervisor-only admin control.

### T4: Mid-Session MCP Rug Pull and Tool Poisoning (OWASP ASI04)
* **Attack:** A third-party or compromised MCP server alters tool descriptions or JSON input schemas between runs or mid-session via `notifications/tools/list_changed` to inject hidden instructions or hijack calls.
* **Controls:**
  * `taintlock.yaml` enforces `require_lock: true` for every declared MCP server.
  * `taintlock.lock` stores canonical JSON SHA-256 digests (`sha256:<64hex>`) over sorted tool names, descriptions, and recursively sorted `inputSchema` objects.
  * Any schema drift or mid-session mutation triggers immediate child process-group termination (`SIGKILL`), a JSON-RPC error returned to the agent, and an `ASI04` audit record.

### T5: Host Credential Theft and Local Persistence
* **Attack:** A prompt-injected command or compromised tool attempts to read host credentials (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.netrc`) or install persistence in `~/.ssh/authorized_keys`, `.git/hooks`, `~/.zshrc`, `~/.bashrc`, or `~/Library/LaunchAgents`, or plants malicious repository configs (`.mcp.json`, `.vscode/tasks.json`, `.git/hooks`).
* **Controls:**
  * Tier 2 kernel rules deny reads of the listed credential directories (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.netrc`) and writes outside the configured project workspace and ephemeral `$TMPDIR`, as well as writes to `.git/hooks` and startup/persistence paths.
  * The read side is a deny-list. On macOS, Seatbelt allows reads by default and denies only the configured paths, so credential files outside them (for example `~/.config/gh/hosts.yml`) are readable by the agent tree. A default-deny read model would cover that; TaintLock does not do that today.
  * Policy validation refuses overly broad workspaces (`/`, `~`) and refuses OAuth carve-outs targeting credential roots.
  * `taintlock check-repo` performs static pre-flight inspection for unpinned/risky `.mcp.json` and `.cursor/mcp.json`, `.vscode/tasks.json` auto-run tasks, active `.git/hooks`, and wildcard `.claude/settings*.json` permissions.
  * Optional session-scoped PATH shims (`--enable-shims`, created only inside the ephemeral session `tmpdir`) gate mutating `git push`, `gh` write commands, and `ssh` against the supervisor taint engine while keeping local `git status`/`diff`/`commit` frictionless.
  * HTTP/1.1 `Upgrade` requests (such as WebSocket upgrades) fail closed with `501 Not Implemented` on `intercept_hosts` so clients cannot switch out of HTTP/1.1 framing into uninspected binary streams; hosts requiring raw tunneling must be explicitly listed in `tunnel_hosts` (which can never receive injected secrets).

## 3. Audit Integrity Model

* Every security decision is written to an append-only JSONL file where each line links to its predecessor via `prev_hash` and seals all fields with a canonical JSON SHA-256 `entry_hash`.
* Records carry OWASP Agentic Top 10 tags (`ASI01` through `ASI04`, or `NONE`).
* `taintlock audit verify <path>` and `AuditLogger::open` verify sequence monotonicity, genesis anchoring, hash linkage, and canonical record digests, failing closed on any modification, deletion, insertion, reordering, or blank/corrupted line.

## 4. Explicit Out-of-Scope Threats (Non-Goals)

TaintLock does not claim to defend against the following threats:

1. **Host kernel vulnerabilities or sandbox-escape zero-days:** Local OS confinement relies on macOS Seatbelt and Linux Landlock. For untrusted hostile malware, run inside an isolated microVM or hardened container.
2. **Unsupervised code executed outside TaintLock:** If the user later runs agent-edited scripts or tests outside `taintlock run`, TaintLock cannot confine that separate execution.
3. **Covert exfiltration of non-secret workspace source code over the allowlisted LLM endpoint:** When an agent is permitted to send workspace code to `api.anthropic.com` or `api.openai.com`, TaintLock scrubs vaulted secrets but cannot semantically distinguish legitimate source context from prompt-injected non-secret prose sent to the same inference API.
4. **Linux kernels older than 6.7 without network namespaces:** Landlock filesystem confinement works on Linux 5.15+, while TCP connect restrictions require Landlock ABI v4 (Linux 6.7+). On Linux `< 6.7`, custom binaries that ignore `HTTPS_PROXY` can bypass proxy enforcement unless isolated in a network namespace.
5. **Certificate-pinned hosts listed in `tunnel_hosts`:** Opaque `CONNECT` tunneling preserves compatibility for pinned read-only registries (such as `crates.io` or `registry.npmjs.org`) at the cost of no payload inspection; TaintLock enforces that secrets can never be bound to `tunnel_hosts`.
6. **Subscription OAuth carve-outs (`auth_mode: oauth-compat`):** OAuth compatibility mode grants narrow read access to agent auth configuration paths (such as `~/.claude`) rather than full LLM API-key blinding, while keeping project/SaaS secret vaulting, taint gates, and host credential confinement active.
7. **Root or physical host compromise:** An attacker with root privileges on the host can inspect supervisor RAM or modify local binaries.
8. **Taint or denial driven by `taint.sensitive_paths`:** The `taint.sensitive_paths` policy field is reserved and not enforced. It is validated and accepted, but listing a path there does not deny reads of it and does not raise `SENSITIVE_READ`, because the supervisor does not observe file reads made by the confined agent tree. Use `sandbox.deny_read` to block reads of a file. On Linux, the Landlock rules are an allow-list that grants the whole workspace and `$TMPDIR`: `sandbox.deny_read` entries inside them are not carved out, so a workspace file such as `.env` is only kernel-denied on macOS (Seatbelt). `SENSITIVE_READ` is raised today when a vaulted secret is injected for a non-LLM host, or when a client reports it over the supervisor IPC.
