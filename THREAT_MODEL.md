# TaintLock Threat Model

This document defines TaintLock’s trust boundaries, controls and non-goals. Policy validation rejects malformed policies and wildcard egress allowlists. `taintlock audit verify` and `AuditLogger::open` report detected chain errors. First-run MCP pinning can be explicitly authorized or approved interactively.

## 1. Trust Boundaries

TaintLock separates execution into two privilege domains on the developer's local workstation:

1. **Unsandboxed Supervisor (`taintlock`)**
   * Runs under the developer's host UID.
   * Exclusively holds real API keys and secrets in RAM (loaded from macOS Keychain, Linux Secret Service, or an out-of-sandbox `.env` file).
   * Owns the ephemeral per-session TLS CA, selective TLS MITM proxy (`127.0.0.1:<ephemeral>`), shared in-memory session taint state machine, authenticated Unix domain socket IPC hub, MCP `stdio` JSON-RPC proxy, PTY byte-scrubber, and append-only hash-chained JSONL audit ledger.
   * Exposes an out-of-band `/dev/tty` approval gate and a supervisor-only taint-clear control that the confined child cannot invoke.
2. **Confined Coding Agent Tree**
   * Intended to run local CLI commands or coding-agent processes, their subshells, and child tool invocations inside OS kernel confinement (macOS Seatbelt `sandbox-exec` or Linux Landlock). Current verification is limited to local offline fixtures on macOS ARM64 and hosted Linux `x86_64` CI unit/schema checks; no live vendor subscription or authenticated model completion is shipped or verified, standalone Linux host Landlock confinement verification remains incomplete, and Seatbelt/Landlock write-confinement of the simulated pending store and mock sink is not verified.
   * Receives only opaque session-bound secret handles (`tl_sec_<32hex>`) in environment variables, never real secret bytes.
   * Trusts the ephemeral session CA strictly through child process environment variables (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `CARGO_HTTP_CAINFO`) without modifying the host system trust store.
   * Applies platform-specific outbound network rules: on macOS, configured Seatbelt rules (exercised in offline fixture tests) deny outbound network connections except `localhost:<proxy_port>` and the supervisor IPC Unix socket; on Linux, Landlock targets TCP `connect` port restriction to `proxy_port` only under ABI v4 (Linux 6.7+, without UDP or non-TCP raw-socket blocking and with standalone host verification incomplete; Linux `< 6.7` requires a separate network namespace to block direct TCP bypasses).
   * An opt-in compose mode (`--sandbox-mode compose-bwrap`, Linux only) replaces Landlock with a bubblewrap namespace box and lets Claude Code's own sandbox run inside it for shell commands. It is off by default. Section 5 says what it gives and what it gives up.

## 2. In-Scope Threats

TaintLock is designed to mitigate five concrete local coding-agent attack classes:

### T1: Indirect Prompt Injection Leading to Secret Exfiltration (OWASP ASI01, ASI02)
* **Attack:** Untrusted content from a web page, GitHub issue, repository README, or MCP tool output instructs the coding agent to read `.env` or dump environment variables and exfiltrate them over `curl`, Python/Node HTTP clients, or an MCP tool.
* **Controls:**
  * Vaulted secrets are injected into the child environment only as opaque handles (`tl_sec_<32hex>`), with real values substituted at the TLS proxy boundary only when `(host, method, path_prefix)` matches `taintlock.yaml`. Filesystem read denial of vaulted `.env` files inside the workspace depends on platform confinement: configured macOS Seatbelt rules add vaulted `env_file` paths to `deny_read` (exercised in offline fixture tests), whereas Linux Landlock grants read/write to the entire workspace and `$TMPDIR` and does not carve out workspace `.env` files (see Section 4, item 8).
  * Policy validation and the local proxy enforce strict egress allowlisting that forbids wildcards (`*`, `*.domain`, `0.0.0.0/0`) and unknown hosts on proxied HTTP/HTTPS traffic. Direct proxy bypasses are constrained by platform rules rather than a universal raw-socket block: configured macOS Seatbelt rules restrict outbound network access to `localhost:<proxy_port>` and the supervisor IPC socket in local fixture tests, while Linux Landlock targets TCP `connect` by port on ABI v4 (Linux 6.7+, standalone host verification incomplete; UDP/non-TCP sockets and Linux `< 6.7` are not blocked by Landlock).
  * Configured confinement rules restrict credential reads differently by platform: on macOS, Seatbelt applies explicit `deny_read` rules for configured credential paths (such as `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.netrc`) and vaulted `env_file` paths (exercised in offline fixture tests; reads outside the deny-list remain allowed); on Linux, Landlock uses an allow-list with additional read grants for configured `oauth-compat` paths while granting read/write to the entire workspace and `$TMPDIR` (so workspace `.env` files are not carved out, and standalone Linux host Landlock verification remains incomplete).

### T2: Credential Leakage into LLM Context and Remote Traces (OWASP ASI02)
* **Attack:** A tool, HTTP upstream, or shell command echoes a vaulted API key into stdout, stderr, or an HTTP response body, which the agent then forwards into LLM prompts or cloud telemetry traces.
* **Controls:**
  * Every LLM host listed in `egress.llm_hosts` must be in `egress.intercept_hosts` so response and request payloads pass through TaintLock's proxy.
  * Bidirectional sliding-window byte-scrubbing on HTTP responses and child PTY streams redacts raw, standard Base64, URL-safe Base64, URL-encoded, and JSON-escaped encodings of vaulted secrets across arbitrary chunk boundaries.

### T3: Cross-Surface Toxic Tool Chaining (OWASP ASI01, ASI03)
* **Attack:** The agent ingests untrusted data on one surface (such as an MCP `stdio` tool or an external HTTP GET) and then invokes a state-mutating sink on another surface (such as `curl -X POST` to a webhook, `git push`, `gh`, or a mutating MCP tool).
* **Controls:**
  * One shared in-memory taint ledger tracks `UNTRUSTED_READ` and `SENSITIVE_READ` across HTTP, MCP, and shell surfaces.
  * MCP `tools/call` and `resources/read` responses are classified before they are forwarded. Optional `resource_rules` classify by origin URI taken from protocol metadata, never from content; a covered read whose origin is missing, malformed or unmatched is `UNTRUSTED_READ`. This relies on the pinned MCP server reporting origins honestly. A server that lies, or relays origin metadata from remote content, defeats a `trusted` rule.
  * Tier 0 local coding operations (local builds, tests, workspace edits, read-only `git status`/`diff`, and secret-scrubbed LLM inference) remain allowed to avoid taint fatigue.
  * Tier 1 external mutating sinks can only be configured as `deny` or `prompt` after `UNTRUSTED_READ` (policy validation forbids `allow`), requiring out-of-band human confirmation displaying the action diff and SHA-256 action hash.
  * Confined child processes cannot clear taint without the supervisor-only admin control.

### T4: Mid-Session MCP Rug Pull and Tool Poisoning (OWASP ASI04)
* **Attack:** A third-party or compromised MCP server alters tool descriptions or JSON input schemas between runs or mid-session via `notifications/tools/list_changed` to inject hidden instructions or hijack calls.
* **Controls:**
  * `taintlock.yaml` enforces `require_lock: true` for every declared MCP server.
  * `taintlock.lock` stores canonical JSON SHA-256 digests (`sha256:<64hex>`) over sorted tool names, descriptions, and recursively sorted `inputSchema` objects.
  * On detected schema drift, the MCP proxy attempts to kill the child process group. If logging is configured, it then attempts an `ASI04` audit append. An audit error propagates before the proxy can attempt a JSON-RPC error reply for a request with an ID.

### T5: Host Credential Theft and Local Persistence
* **Attack:** A prompt-injected command or compromised tool attempts to read host credentials (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.netrc`) or install persistence in `~/.ssh/authorized_keys`, `.git/hooks`, `~/.zshrc`, `~/.bashrc`, or `~/Library/LaunchAgents`, or plants malicious repository configs (`.mcp.json`, `.vscode/tasks.json`, `.git/hooks`).
* **Controls:**
  * Configured platform confinement rules target credential read and persistence write paths differently and do not establish a blanket write-confinement guarantee:
    * **macOS (Seatbelt, offline fixture behavior):** Generated SBPL rules deny `file-read*` on configured `deny_read` paths (such as `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.netrc`, and vaulted `env_file` paths) and emit `(deny file-write*)` with allows for `$WORKSPACE`, `$TMPDIR`, and `/dev/null`/`/dev/tty`/`/dev/ttys*`, followed by last-match-wins `deny file-write*` entries for configured `deny_write` paths (such as `.git/hooks` and startup/persistence targets). Offline macOS fixture tests exercise fixture `$HOME/.ssh/authorized_keys` and `.git/hooks` write denials, while Seatbelt write-confinement of the simulated pending store and mock sink is **not verified** (see Section 4, item 9).
    * **Linux (Landlock targets; standalone host verification incomplete):** The Landlock backend builds an allow-list granting read-only access to standard system roots with additional read grants for configured `oauth-compat` paths and read/write access to the entire configured `$WORKSPACE` and `$TMPDIR` (plus `/dev/null`, `/dev/tty`, `/dev/pts`). It does **not** carve out `.git/hooks` or workspace `.env` files inside `$WORKSPACE`, does not verify write-confinement of the pending store or mock sink, and standalone Linux host Landlock confinement remains unverified.
  * On macOS, the read side is a deny-list: Seatbelt allows reads by default and denies only the configured paths, so credential files outside them (for example `~/.config/gh/hosts.yml`) are readable by the agent tree. A default-deny read model would cover that; TaintLock does not do that today.
  * Policy validation refuses overly broad workspaces (`/`, `~`) and refuses OAuth carve-outs targeting credential roots.
  * `taintlock check-repo` performs static pre-flight inspection for unpinned/risky `.mcp.json` and `.cursor/mcp.json`, `.vscode/tasks.json` auto-run tasks, active `.git/hooks`, and wildcard `.claude/settings*.json` permissions.
  * Optional session-scoped PATH shims (`--enable-shims`, created only inside the ephemeral session `tmpdir`) gate mutating `git push`, `gh` write commands, and `ssh` against the supervisor taint engine while keeping local `git status`/`diff`/`commit` frictionless.
  * With `shell_network_write: deny`, the hook adapter refuses every shell call and every skill shell command that a pinned Claude Code binary reports, before it runs and from the first call on, so one command that reads and sends does not start. Such a policy starts no other command. This holds only for calls the client reports and for a client that keeps to the answer (see Section 4, item 11). The default `prompt` is unchanged.
  * HTTP/1.1 `Upgrade` requests (such as WebSocket upgrades) fail closed with `501 Not Implemented` on `intercept_hosts` so clients cannot switch out of HTTP/1.1 framing into uninspected binary streams; hosts requiring raw tunneling must be explicitly listed in `tunnel_hosts` (which can never receive injected secrets).

## 3. Audit Integrity Model

* Audit records link to the previous JSONL entry through `prev_hash` and include a canonical SHA-256 `entry_hash`. With audit logging configured, append or lock failures can stop proxy processing, cause an IPC denial or error, propagate from MCP handling, or fail session reporting. Previously completed effects are not rolled back. Kernel sandbox denials do not produce audit records.
* Records carry OWASP Agentic Top 10 tags (`ASI01` through `ASI04`, or `NONE`).
* `taintlock audit verify <path>` and `AuditLogger::open` check the supplied file's internal chain consistency—sequence monotonicity from `seq = 0`, genesis `prev_hash` anchoring, `prev_hash` linkage between adjacent records, and canonical SHA-256 `entry_hash` digests—failing closed on detected verification errors (modifications, interior or genesis deletions, insertions, reordering, or blank/corrupted lines). Because verification has no independent expected record count or head hash, it cannot by itself detect trailing-record truncation or replacement with a separate internally valid chain (nor prove log authorship).
* `AuditLogger` takes an exclusive advisory `flock` when opening the log and for each append. Cooperating processes using the same file serialize chain refresh, write and sync. Independent readers and writers that ignore this lock are outside that coordination.

## 4. Explicit Out-of-Scope Threats (Non-Goals)

TaintLock does not claim to defend against the following threats:

1. **Host kernel vulnerabilities or sandbox-escape zero-days:** Local OS confinement relies on macOS Seatbelt and Linux Landlock and, in compose mode, on unprivileged user, mount, network and PID namespaces set up by bubblewrap. For untrusted hostile malware, run inside an isolated microVM or hardened container.
2. **Unsupervised code executed outside TaintLock:** If the user later runs agent-edited scripts or tests outside `taintlock run`, TaintLock cannot confine that separate execution.
3. **Covert exfiltration of non-secret workspace source code over the allowlisted LLM endpoint:** When an agent is permitted to send workspace code to `api.anthropic.com` or `api.openai.com`, TaintLock scrubs vaulted secrets but cannot semantically distinguish legitimate source context from prompt-injected non-secret prose sent to the same inference API.
4. **Linux kernels older than 6.7 without network namespaces:** Landlock filesystem rules target Linux 5.15+, while TCP connect restrictions target Landlock ABI v4 (Linux 6.7+). On Linux `< 6.7`, custom binaries that ignore `HTTPS_PROXY` can bypass proxy enforcement unless isolated in a network namespace.
5. **Certificate-pinned hosts listed in `tunnel_hosts`:** Opaque `CONNECT` tunneling preserves compatibility for pinned read-only registries (such as `crates.io` or `registry.npmjs.org`) at the cost of no payload inspection; TaintLock enforces that secrets can never be bound to `tunnel_hosts`.
6. **Subscription OAuth carve-outs (`auth_mode: oauth-compat`) and unverified live vendor integrations:** No live vendor subscription or authenticated model completion is shipped or verified. `oauth-compat` mode is experimental and unsupported for live first-party Claude Code fresh login and token renewal inside TaintLock's current read-only confinement and minimal host allowlist; local signed-in status alone does not establish live wrapped compatibility (`doctor` and `wrap --dry-run` report host prerequisites, perform YAML/schema policy validation only for auth, and emit an explicit warning without checking credentials or accounts). Documented native vendor hook/approval interfaces (such as Codex CLI and Antigravity CLI) have fail-open limits and do not by themselves prove vendor-side enforcement via local hooks alone. The experimental `--require-hooks` adapter has not been verified with a live vendor client (see item 10).
7. **Root or physical host compromise:** An attacker with root privileges on the host can inspect supervisor RAM or modify local binaries.
8. **Taint or denial driven by `taint.sensitive_paths`:** The `taint.sensitive_paths` policy field is reserved and not enforced. It is validated and accepted, but listing a path there does not deny reads of it and does not raise `SENSITIVE_READ`, because the supervisor does not observe file reads made by the confined agent tree. The opt-in `taintlock read-file` command records and taints only the reads made through it and does not consult this field. Use `sandbox.deny_read` to block reads of a file. On Linux, the Landlock rules are an allow-list that grants the whole workspace and `$TMPDIR`: `sandbox.deny_read` entries inside them are not carved out, so a workspace file such as `.env` is only kernel-denied on macOS (Seatbelt). `SENSITIVE_READ` is raised today when a vaulted secret is injected for a non-LLM host, or when a client reports it over the supervisor IPC.
9. **Pending-store kernel write confinement and unsupported platforms:** The local `taintlock pending` workflow uses a local **SIMULATED** JSONL mock sink only (no external tool execution or network delivery). Path checks verify directory placement, not Seatbelt or Landlock write-confinement of the pending store or simulated mock sink. Standalone Linux package and live host Landlock confinement verification remain incomplete/unverified, and Windows is roadmap-only (not supported; requires a separate future confinement design and independent verification, not a POSIX shell-script port).
10. **Tool calls a vendor does not report, and same-user changes to hook files:** `run --require-hooks` fails closed for the events it receives, but it cannot detect a tool call for which the vendor runs no hook. Without root, the pinned hook files belong to the same user as the supervised command: the sandbox blocks writes to them but not `chmod`, any process of that user outside the sandbox can replace them, and a change undone between two checks is not seen. Every process in the session inherits the token that sends hook events, so a session start receipt shows that a hook ran, not that all later calls are reported. A vendor session that says it continues an earlier one starts marked, unless this supervisor saw it start. That rests on the source and session id the client reports: a resumed session reported as `startup` starts clean. Plugins and remotely managed vendor settings are not inspected.
11. **What a denied shell leaves open:** `shell_network_write: deny` is enforced by the vendor client acting on a hook's answer. It was checked offline with Claude Code 2.1.353 and a scripted model: `PreToolUse` refusals for shell calls, and `PreSkillShellCommand` refusals and the `disableSkillShellExecution` setting for a skill in the user's directory. No live session was run, and skills that ship with the client or come from an administrator were not tried. The setting's own description does not name those two sources, so for them only the hook stands. Commands the client starts on its own account (from its settings, or to launch MCP servers) are no tool calls, and which hooks report them was not examined. Vendor web tools (`WebFetch`, `WebSearch`) are marked as reads and not refused, although a URL can carry data. Files the agent edits can take effect when someone runs them later. Codex is refused under this rule, because its managed hooks were never tried.
12. **What compose mode leaves open:** The opt-in mode of section 5 does not defend against kernel bugs in user namespaces, does not turn the vendor sandbox into a boundary that TaintLock vouches for, and is not shown to hold for a model-driven session or on macOS. Section 5.3 lists what it gives up against the default, section 5.4 what it does not do, and section 5.5 what has and has not been checked.

## 5. Compose Mode (Opt-in, Linux Only)

**Status: experimental, off by default.** It was written against this section and tested on one Linux x86_64 host (section 5.5). Nothing here changes a session that does not ask for the mode.

### 5.1 What it is

* The agent runs inside an outer bubblewrap box: its own user, mount, network, PID and IPC namespaces. No Landlock is applied in this mode. The box is an allowlist: a path that TaintLock does not bind does not exist in it.
* Shell commands run one level further in, inside the sandbox that Claude Code builds itself (a second bubblewrap with its own namespaces). TaintLock forces that sandbox on and strict through a pinned settings file.
* TaintLock checks all of this itself before the command starts and refuses to start if any check fails. It does not take the client's own report as enough.
* The mode needs verified hooks of a pinned Claude Code binary (`--require-hooks claude`).

### 5.2 What it gives on Linux

* The shell can run under `shell_network_write: deny`. In default mode that rule removes the shell altogether.
* The shell has one network route: a TaintLock listener that serves shell traffic only, never a model host, and never adds a vaulted secret. After the session has read anything untrusted, TaintLock closes that route (`deny`) or asks (`prompt`). The kernel enforces "only that route" through the vendor's network namespace, with the outer namespace behind it. Every reported shell call counts as an untrusted read, so in practice the route is closed or questioned from the first call on.
* The agent process, MCP servers and hooks have no network route except TaintLock's listeners. That covers TCP, UDP and abstract Unix sockets.
* Only two places can be written so that it lasts on the host: the workspace, without its `.claude` directory and the paths under `sandbox.deny_read` and `sandbox.deny_write` that exist at the start, and the session's temporary directory, which TaintLock removes at the end unless it is killed. This holds for the shell and for the file tools.
* Other writes succeed and never reach the host: in the box, the home directory, `/tmp` and `/dev` (with `/dev/shm`) are filesystems in memory (`tmpfs`) of its own. Home and `/tmp` start empty, and all three are discarded when the box exits. The kernel refuses writes to every other path of the host that the box shows.
* `sandbox.deny_read` and `sandbox.deny_write` entries inside the workspace are enforced on Linux for the first time, for paths that exist when the session starts. `session_start` counts the ones that do not.
* Tests that bind and connect on loopback work in the shell.
* A process that leaves its session or process group still dies with the box.
* No project settings file can appear during the session: the workspace's `.claude` directory is read-only.

### 5.3 What it gives up, against the default on Linux

* **Landlock and its "no new privileges" start.** Confinement rests on namespaces. The agent tree can create user namespaces, because nesting needs that. Unprivileged user namespaces have a history of kernel privilege bugs.
* **A host requirement that widens the host.** On Ubuntu 24.04 and later bubblewrap needs an AppArmor profile that lets `/usr/bin/bwrap` create user namespaces. With the profile that the vendor's message recommends, any local program can obtain a user namespace by starting through `bwrap`. That is a property of the host, not only of the session.
* **A dependency on a vendor component.** The shell boundary is Claude Code's sandbox. Its vendor does not call it a security boundary. TaintLock depends on the client honouring its settings, checked for one build (2.1.353). A bug there is TaintLock's to disclose.
* **A throwaway home and `/tmp`.** Both are empty filesystems in memory (section 5.2). Writes there succeed and are discarded, where the default refuses them. A program that reports success for such a write has not saved anything on the host. Claude Code's own state does not persist across sessions unless a path is bound, and bound paths are read-only.
* **Reads by the agent's own file tools.** A path bound for the agent (for example `~/.claude` in `oauth-compat`) is hidden from the shell by the vendor's deny list, but the agent's `Read` tool can read it. The same holds in default mode.
* **Side effects in the workspace.** TaintLock creates `.claude` if it is missing and removes it afterwards if it is still empty. Claude Code's sandbox creates directories under `.git` and, during each shell call, empty read-only placeholder files such as `.bashrc`, `.gitconfig` and `.mcp.json`. A session killed in the middle of a call leaves them behind. TaintLock removes such a file only if it is empty, has mode `0444` and a single link, and only for one of two reasons. Either nothing had its name when the session started, so it appeared while the session ran. Or it is the very file that an earlier compose session saw appear: a running session looks about every 15 ms and records the device, inode, change time and modification time of such files in a private record in `~/.local/state/taintlock/compose-stubs`, outside the box, and after a kill the next compose session in the same workspace removes only files that match all of it. A file that was there before these sessions is never removed, whatever it looks like, and neither is one that somebody makes, replaces or changes after a kill while no compose session runs in the workspace. While another compose session runs in the workspace nothing is removed, and the last one to end cleans up. Files that look like a placeholder and stay are named in `session_end`. What remains: a file of exactly that shape that somebody else makes under a free name while a session runs is taken for a placeholder, by that session or by the one that cleans up after it. And a placeholder that appears just before a kill, too late to be recorded, stays until the user removes it.
* **Shims and SSH.** `--enable-shims` is refused. SOCKS is refused, so tools that only speak SOCKS have no network.

### 5.4 What it does not do, in any mode

* It does not stop data going to the model provider through the agent.
* It does not inspect what an allowed tunnel carries. Tunnels from the shell are opaque. A tunnel that is open stays open when the session is marked.
* It does not make the shell door "shell only" in the strict sense. The agent process can reach it too. What holds is the reverse: the shell can reach nothing else.
* It does not hide a Unix socket file that lies under a bound path (the workspace, a `compose_read_paths` entry).
* It does not keep the shell from the supervisor's own socket by itself. The session token is in the environment of every process, as before. Claude Code's sandbox blocks the creation of Unix sockets with a seccomp filter. TaintLock relies on that and does not add its own.
* It does not hide that a denied path exists. The path is covered by an empty file or directory. A process that is root in a user namespace of its own can open that cover, and finds it empty.
* TaintLock never says that this mode "stops exfiltration" or is a "secure sandbox".

### 5.5 What was checked, and what was not

* Checked offline on one Ubuntu 24.04 host (x86_64, kernel 6.8, bubblewrap 0.9.0, socat 1.8.0.0, Claude Code 2.1.353) by the tests in `tests/compose_bwrap.rs`: the box with the real tools, the trial before a session and what makes it fail, whole sessions of a stand-in for the client, their teardown, and the client's own shell sandbox through `claude mcp serve` with hooks sent by the stand-in. Hosted CI does not run these tests.
* **Not checked:** a session driven by a model; an interactive terminal session in the box; sign-in and token renewal; what a model-driven session does with `dangerouslyDisableSandbox`; `excludedCommands` merged from another settings layer; other kernels and distributions; hosts without the AppArmor profile; TaintLock started from a process that is itself under AppArmor (a snap, some containers); a setuid bubblewrap, which is refused.
* **macOS is UNVERIFIED.** Nothing in this mode was run on a Mac. `--sandbox-mode compose-bwrap` is refused there. Nested Seatbelt is expected to fail and was not tried.
* **Codex** is refused in this mode.
