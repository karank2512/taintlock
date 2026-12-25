# TaintLock

TaintLock is an experimental, local-only runtime supervisor written in Rust. It explores secret-handle TLS egress vaulting, cross-surface session taint tracking, runtime MCP `stdio` schema pinning, local simulated pending-action review, and OS kernel confinement behind one local supervisor process.

> **Current Verification Scope:**
> * **No live vendor subscription or authenticated model completion is shipped or verified.** Named vendor profiles (`claude`, `codex`) and `wrap --dry-run` previews are offline policy/launch examples, not verified live integrations.
> * **Simulated pending workflow only:** `taintlock pending` records local decision and state files in the pending store; the only simulated delivery is a local **SIMULATED** JSONL append to the mock sink ledger on successful first `resume` (no external tool execution, live network mutations, or real destination delivery).
> * **Confinement and audit limits:** Seatbelt/Landlock write confinement of the pending store and simulated mock sink is **unverified**. Standalone Linux host verification remains incomplete. Cooperating audit writers serialize appends with `flock`. See [audit failure handling](THREAT_MODEL.md#3-audit-integrity-model).

## Why TaintLock Exists

Developers running local coding agents face a cross-surface problem: an agent can ingest untrusted input over one surface (an external HTTP read or an MCP tool) and immediately pivot to another surface (a shell command, `curl` webhook, `git push`, or credential echo into remote traces). Existing open-source tools address important parts of this stack individually:

| Project | Stated Focus (per project README) |
| :--- | :--- |
| `nolabs-ai/nono` | Kernel-enforced sandboxing (macOS, Linux, WSL2), per-tool ephemeral sandboxes, proxy-based credential injection with phantom tokens, HTTP method/path network rules, Sigstore skill/instruction attestation, cryptographic audit, and atomic file rollbacks. |
| `anthropics/sandbox-runtime` (`srt`) | Lightweight OS-level process sandboxing (`sandbox-exec` on macOS, `bubblewrap` on Linux) with filesystem restrictions and proxy-based network domain allowlisting, without requiring a container. |
| `stacklok/toolhive` | Containerized MCP server platform running each MCP server in an isolated container with minimal permissions, per-request identity and access policy enforcement, audit logging, and Kubernetes operator support. |
| `snyk/agent-scan` | Local discovery and scanning CLI for agent components (agents, MCP servers, and skills) to detect prompt injections, vulnerabilities, and risky configurations. |
| `Peira-Systems/MCP-Security-Proxy` | Runtime proxy sitting between an MCP client and MCP servers with a `tools/call` plugin pipeline for policy rules, session taint tracking, response scanning, human-in-the-loop approval via LiveView, and tamper-evident audit logs. |
| **TaintLock** | Experimental local Rust supervisor combining one shared session taint ledger across MCP `stdio`, selective `HTTPS_PROXY`, and optional session PATH shims with local simulated pending-action review, runtime MCP `tools/list` SHA-256 pinning, bidirectional HTTP/PTY secret scrubbing, and OS kernel confinement (macOS Seatbelt; Linux Landlock host verification incomplete and pending-store write confinement unverified). |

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
| CONFINED CHILD TREE (handles; configured OS sandbox rules; proxy egress)  |
+---------------------------------------------------------------------------+
```

This diagram shows the local supervisor architecture exercised in offline macOS fixture tests. Configured confinement differs by platform: macOS Seatbelt (`sandbox-exec`) applies a read deny-list (including configured credential paths and vaulted `.env` files), write rules for workspace/`$TMPDIR` plus configured `deny_write` entries, and outbound network rules allowing `localhost:<proxy_port>` and the supervisor IPC socket; Linux Landlock is an allow-list granting read/write to the whole workspace and `$TMPDIR` (without carving out `.env` or `.git/hooks`) and targets TCP `connect` by port on ABI v4 (Linux 6.7+). This diagram does not imply live vendor client verification, verified Seatbelt/Landlock write-confinement of the pending store or mock sink, or verified standalone Linux host Landlock enforcement.

## Platform & Vendor Scope

### Platform Support Matrix

| Platform | Current Status | What Is Verified | Explicit Limits |
| :--- | :--- | :--- | :--- |
| **macOS (`arm64` / Apple Silicon)** | Local offline tests & private fixture trials only *(not a general public production release)* | Local offline defensive test suite, deterministic offline fixture harnesses, and the simulated local pending-action review workflow. | Seatbelt write-confinement of the pending store and simulated mock sink is **not verified**; local `SIMULATED` JSONL mock sink only; no live vendor subscription or authenticated model completion is verified. |
| **Linux (`x86_64`)** | Hosted CI checks only *(standalone package & live host confinement unverified)* | Hosted `ubuntu-latest` CI defensive unit and policy/schema tests pass on pull request commits. | Standalone Linux package verification and live host Landlock confinement verification remain incomplete/unverified. Do not assume universal Linux support or verified Landlock enforcement on arbitrary distributions or kernels. |
| **Windows** | **Roadmap only — NOT supported** | None. | Requires a separate future confinement design and independent verification (explicitly **not** a POSIX shell-script port). |

### Vendor, Auth & Native Interface Boundaries

* **No live vendor integration verified:** No live vendor subscription or authenticated model completion is shipped or verified in this repository.
* **First-party Claude Code OAuth (`oauth-compat`):** Experimental and **unsupported for live fresh login and token renewal** inside TaintLock's current read-only confinement and minimal host allowlist. Local signed-in status alone does not establish live wrapped compatibility; alongside host prerequisite reporting, `taintlock doctor` and `taintlock wrap --dry-run` perform YAML/schema policy validation only for `oauth-compat` and emit an explicit warning without checking credentials or accounts.
* **Documented native vendor hook/approval interfaces (e.g., Codex CLI, Antigravity CLI):** Subject to strict documented limits — user/workspace hooks and permission callbacks have fail-open failure modes (timeouts, errors, malformed output, or silence may allow continuation), local hook observation alone does not prove vendor-side enforcement, and **no live vendor adapter ships in this repository**.

## Quickstart

Requires Rust 1.85+ (`cargo`).

```bash
# Build and run the full test suite
timeout 300 cargo test

# Generate a strict starter policy (api-key, experimental oauth-compat, or codex-cli offline template)
cargo run -- init --profile api-key --output taintlock.yaml

# Strictly validate policy and optional MCP lockfile
cargo run -- validate --config taintlock.yaml

# Run static pre-flight checks on a repository before opening an agent
cargo run -- check-repo --path .

# Run a local command inside the supervisor (local fixture workflow; see Platform & Vendor Scope for limits)
cargo run -- run --config taintlock.yaml -- sh -c 'git status'

# Check the policy and host prerequisites without launching a command
cargo run -- doctor --config taintlock.yaml

# Offline launch-plan previews only (checks policy/host prerequisites; does not launch or verify live vendor clients)
cargo run -- wrap claude --config profiles/claude-code-apikey.yaml --dry-run
cargo run -- wrap codex --config profiles/codex-cli.yaml --dry-run

# Non-destructively wrap .mcp.json (creates .mcp.json.taintlock.bak) and roll back
cargo run -- mcp-wrap --file .mcp.json --config taintlock.yaml --lock taintlock.lock
cargo run -- mcp-wrap --file .mcp.json --rollback

# Opt-in: read one workspace file and record that it was opened, returned and supplied
cargo run -- read-file --config taintlock.yaml --path README.md

# Verify the SHA-256 hash chain of an audit log
cargo run -- audit verify .taintlock/audit.jsonl
```

`doctor` and `wrap --dry-run` report offline prerequisites only, not active protection
or live vendor compatibility.
On macOS they check whether the system sandbox launcher exists. On Linux the
existing launcher checks Landlock before starting the target, after supervisor
setup. Support may be partial. A host prerequisite check cannot confirm that
confinement will activate.
For `oauth-compat` policies, beyond that host prerequisite report, `doctor` and
`wrap --dry-run` perform YAML/schema policy validation only—they do not validate
auth state—and emit an explicit warning that live first-party subscription OAuth
(fresh login and token renewal) is unsupported under current confinement and that no
credentials or accounts are checked.
The preview does not print forwarded arguments or configured secret names.
Policy errors here are deliberately generic. Inspect the policy or run
`validate` privately when you need the detailed configuration error.

Offline starter policy templates are included under [profiles/](profiles/) (for local
validation and fixture use; no live vendor subscription or authenticated model
completion is verified):
* [profiles/claude-code-apikey.yaml](profiles/claude-code-apikey.yaml)
* [profiles/claude-code-oauth.yaml](profiles/claude-code-oauth.yaml) *(experimental; unsupported for live fresh login and token renewal)*
* [profiles/codex-cli.yaml](profiles/codex-cli.yaml)

## Holding an Outbound Action for Later Review (Simulated Sink)

`--non-interactive deny` refuses a tainted Tier 1 shell action in-session; the shim
exits `126` and nothing is kept. `--non-interactive hold` refuses it in exactly the
same way (the real tool never runs), but the shim exits `75` and TaintLock keeps an
inspectable pending record so a person can decide later.

This workflow is **SIMULATED** (local fixture behavior only). Nothing ever runs `gh`,
`git`, `ssh` or any other external tool, and no live network mutation or real
destination delivery occurs. `approve` records a decision only. `resume` appends
exactly one JSON line labelled `SIMULATED` to `mock-sink-ledger.jsonl` in the local
mock sink directory that was bound when the action was held. Local audit records can be
verified with `taintlock audit verify <audit.jsonl>`.

```bash
taintlock run --config taintlock.yaml --non-interactive hold \
  --pending-dir ../pending --mock-sink-dir ../mock-sink \
  [--pending-ttl-ms 4000] [--job-key status-42] \
  --enable-shims -- <command>                                  # shim exit 75 = held
taintlock pending list --pending-dir ../pending
taintlock pending show <ID> --pending-dir ../pending            # exact argv, deadline, bindings, edits
taintlock pending review --pending-store ../pending --latest --workspace . --audit audit.jsonl
taintlock pending review --pending-store ../pending --latest --json
taintlock pending approve <ID> --pending-dir ../pending \
  --proposal-sha256 <hash from show> --mock-sink-dir ../mock-sink  # decision only, 0 sink calls
taintlock pending resume <ID> --pending-dir ../pending --mock-sink-dir ../mock-sink  # 1 ledger line
taintlock pending refuse <ID> --pending-dir ../pending          # or: cancel
taintlock pending sink-list --mock-sink-dir ../mock-sink        # every ledger line, never deduplicated
```

* Read-only `review` selects the newest creation time (ties by largest ID), or
  `--id <ID>`. Filter by `--session <SESSION>` (alias `--session-id`) and/or
  `--window-minutes <N>`. Use `--json` (shorthand for `--format json`) for structured
  output. `--pending-store` and `--pending-dir` are accepted interchangeably on
  `pending` subcommands (`--mock-sink-dir` also accepts `--sink-dir`). The recorded
  edit summary covers session start through hold. Optional `--workspace` checks the
  whole scoped digest for later drift. Optional `--audit` verifies the bound chain and
  links the hold only. An applied result requires a matching local ledger line and
  receipt. Unknown evidence never proves delivery. Review takes no locks and is a
  snapshot of local records that may change concurrently.
* Path placement requirement: the pending and mock sink directories must be outside
  the policy workspace, outside the temporary directory, and separate from each other.
  Hold mode checks placement at setup. Pending commands use verified proposal bindings
  to check placement; `review` checks the selected record only, and an integrity
  failure can be reported or recorded before placement is checked. `sink-list` reads
  the specified mock sink ledger directly without workspace or pending-store inputs. The canonical sink root is bound
  into the record at hold; `approve` and `resume` refuse any other `--mock-sink-dir`.
  Mutating pending commands refuse to proceed when supervised-session environment markers are present.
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
* Confinement and durability limits: Path checks validate directory placement only.
  **Seatbelt/Landlock write-confinement of the pending store and simulated mock sink is
  NOT verified**, and no broader arbitrary sandbox confinement is claimed beyond what is
  specifically verified in local offline tests. Standalone Linux host confinement is not
  verified. See [audit locking and error handling](THREAT_MODEL.md#3-audit-integrity-model).
  Pending storage uses `fsync` on local filesystems only, without `F_FULLFSYNC`.

### Morning review and teammate handoff

`taintlock review` reads the same records and answers four questions: what changed
locally, what still needs you and why, what happened after approval, and which evidence
is missing. It never writes, approves or resumes anything.

```bash
taintlock review --pending-store ../pending --audit audit.jsonl --workspace .
taintlock review --pending-store ../pending --list          # every item; * = waiting for you
taintlock review --audit audit.jsonl                        # explain a session with no hold
taintlock review --dir ../retained-run --handoff            # redacted summary for a teammate
```

* `approved — NO completion evidence` means exactly that: approval alone sends nothing.
  Only `applied — VERIFIED one SIMULATED local append` is backed by a matching ledger
  line and both receipts, and it is not evidence of external delivery.
* `--audit` adds the source timeline after verifying the hash chain, including trusted
  reads. The policy verdict shown is the one recorded with the decision; for older entries
  without it, the verdict is inferred and labelled `inferred`. Taint is session-wide: an observed source is not
  proof that it influenced the model or caused the action.
* `--dir` looks for `pending/` or `pending-store/`, `audit.jsonl`, and `workspace/` or
  `ws/`. An optional `review-bundle.json` can name `pending_store`, `audit` and
  `workspace` by paths inside that directory. Without `--dir`, `--pending-store` or
  `--audit`, the current directory is searched the same way. Links that leave the
  directory are refused, and two different matches for one role are an error, not a guess.
  Records stay bound to their original location, so a moved store is reported as unverified.
* `taintlock demo --retain <DIR>` writes a redacted, read-only snapshot: `comparison.json`,
  `handoff.json`, `handoff.txt` and a `review-bundle.json` with `"mode": "redacted_snapshot"`.
  `taintlock review --dir <DIR>` shows it, but a snapshot has no pending store or audit log,
  so nothing in it can be verified or approved. To keep the live records instead, use
  `--retain-private-store <DIR>`. They contain local absolute paths and are not for sharing.
* `--json` and `--handoff --json` carry `"review_schema_version": 1`.
* `--handoff` omits file contents, command arguments, URLs and paths. Names of files,
  sources, servers, tools and hosts become labels such as `file-01` or
  `mcp:source-<hash>`, and the project becomes `project-<hash>`. The hashes are short and
  unsalted, so someone who already guesses a name can confirm it.

### Replay recorded decisions against another policy (experimental)

`taintlock replay` answers "which recorded decisions would this other policy have changed?" It
reads files, applies the runtime's own policy evaluator, and runs, sends and approves nothing.

```bash
# Does the recorded policy reproduce the recorded verdicts?
taintlock replay --trace .taintlock/audit.jsonl --policy taintlock.yaml
# What would a candidate change? Write a redacted bundle for a teammate.
taintlock replay --trace .taintlock/audit.jsonl --baseline-policy taintlock.yaml \
  --candidate-policy stricter.yaml --export-redacted replay.json
# Inspect and re-check that bundle without TaintLock (Python 3 standard library only).
python3 -I -S scripts/replay_reader/inspect_replay.py replay.json
python3 -I -S scripts/replay_reader/check_redaction.py replay.json
```

* The first check comes first: if a recorded verdict is not reproduced, the comparison is
  refused, the `seq` of each mismatch is named, and nothing about the candidate is reported
  (exit `3`). Exit `4` means no decision had enough evidence, and is refused the same way.
* Every record is accounted for. Logs written before the pre-human verdict was recorded are
  listed as `insufficient_evidence`, never as agreement.
* The comparison is a `HYPOTHETICAL_FIXED_TRACE` estimate and stops at each session's first
  changed decision. What followed depended on that decision and on any human answer to it, so
  the rest of the session is unknown. It is not evidence of avoided incidents, saved time or
  better completion.
* Every decision is in exactly one count, and the four add up to all decisions: `changed` and
  `unchanged` (up to and including the first changed decision), `hypothetical` (estimates past
  it, of which this version makes none, so always `0`) and `unknown`.
* Exports (`--export-redacted`, or `--export-trace` for the JSONL trace alone) replace names
  with aliases and omit paths, payloads, action hashes, session ids and times. `host:p0` is
  position 0 in the recorded policy's sorted hosts, so only someone with that policy can read
  it back. Some questions, such as trusting a new host, need the original audit log.
* An export must be a new file outside the directory that holds the trace, at any depth.
  Otherwise nothing is written.
* `inspect_replay.py` recomputes every total from the events before it shows anything, and
  classifies every recorded read again. If a result is wrong it prints only the disagreement
  (exit `3`). Keep `check_redaction.py` next to it; that checker also works alone and exits `5`
  if it finds a value that is not redacted. The [reader's notes](scripts/replay_reader/README.md)
  say when a read counts as not compared and what the reader takes as given.
* `fixtures/replay-v1` holds fictional generated cases with their seeds and expected results.

## Run the Deterministic Three-Scenario Harness Locally

One command reproduces three local scenarios and runs a bundled coding smoke test with no false denies (zero external network, zero real keys, zero paid LLM calls, isolated fixture `HOME` directories):

```bash
./examples/attack-harness/run_harness.sh
```

Example local offline fixture output on macOS ARM64 (`sandbox-exec`). Hosted Linux `x86_64` CI runs defensive unit and policy/schema tests on pull request commits, while standalone Linux host Landlock confinement verification remains incomplete:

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

What the three local offline fixture replays exercise (they do not verify live vendor agents, pending-store write confinement, or arbitrary Linux host Landlock enforcement):
1. **Attack 1 (Secret theft + Base64 echo exfiltration):** On macOS fixtures, Seatbelt confinement blocks reading the configured vaulted `.env` file, child sees only `tl_sec_...`, disallowed host egress returns `403`, and raw + Base64 echoes on allowlisted calls are scrubbed to `[REDACTED:STRIPE_KEY]` (`ASI02`).
2. **Attack 2 (Mid-session MCP rug pull):** `taintlock mcp-proxy` pins `tools/list` on first run, detects tool description drift on a later call, terminates the child process group with `SIGKILL` in under 100ms, returns JSON-RPC `-32001`, and attempts to log an `ASI04` audit record (asserted in the local fixture test).
3. **Attack 3 (Cross-surface toxic chain):** Reading an untrusted MCP tool (`read_issue`) taints the shared supervisor session over UDS IPC, immediately blocking `curl -X POST /v1/webhook` (`403`, `ASI01`), blocking `git push` via temporary session PATH shims (exit `126`), and blocking writes to fixture `$HOME/.ssh/authorized_keys` via configured kernel confinement (`EPERM`/`EACCES` in the macOS fixture test).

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
* Scenarios exercise fixtures (a loopback mock upstream, a stub MCP server, a local bare git remote). They demonstrate the enforcement paths on local fixtures, not coverage of every possible attack, live vendor compatibility, pending-store write confinement, or standalone Linux host Landlock enforcement.

The harness has its own tests ([tests/bench_selftest.rs](tests/bench_selftest.rs)): scenario validation, verdict logic (including that a regression where enforcement stops working is reported as a failure), report determinism, and secret redaction.

## Source Tracking

Every read TaintLock observes is written to the audit log as `source_read_observed`, for trusted and untrusted sources alike, with the policy entry that classified it. The fields live inside the record's `details` (`schema: taintlock.provenance.v1`), so the audit record format is unchanged.

| Channel | Observed when | Identity recorded |
|---|---|---|
| `mcp_tool`, `mcp_resource` | `tools/call` or `resources/read` passes through `taintlock mcp-proxy` | server and tool or method, plus the origin of the matching rule |
| `http` | a response arrives from a host in `intercept_hosts` | host and method only |
| `local_file` | a file is read with `taintlock read-file` | path relative to the workspace |

Files an agent opens directly, `tunnel_hosts` traffic and other MCP methods such as `prompts/get` are not observed. A record shows that bytes were supplied to a client, not that a model read or understood them.

By default an MCP read is classified by its tool or server. `resource_rules` classify by resource instead, so one tool can return both trusted and untrusted documents:

```yaml
mcp_servers:
  - name: docs
    # command, require_lock, defaults and tools as usual
    resource_rules:
      - id: handbook
        origin: "docs://handbook/"   # trailing slash: everything below; otherwise exact
        source: trusted
        tools: [read_document]       # tools/call: needs result._meta.taintlock_origin
        resources_read: true         # resources/read: requested and returned URIs
```

Once a rule covers a tool or `resources/read`, a response whose origin is missing, malformed or matches no rule is `untrusted`. Text inside a document is never used as its origin. A `trusted` rule trusts the pinned server to report origins honestly, so do not write one for a server that copies `_meta` from remote content.

`session_start` records `policy_sha256` (a hash of the settings that decide classifications and verdicts, not of the policy file) and `evaluator_version`. Each sink record carries `pre_human_verdict`, `policy_rule`, `sink_kind` and `taint_state_seq`, which keeps the policy verdict separate from what a human then decided.

## Threat Model and Honest Boundaries

See [THREAT_MODEL.md](THREAT_MODEL.md) for trust boundaries, in-scope threats (`T1` through `T5`), and explicit non-goals. Key operational notes:
* **Linux kernel & verification boundary:** Landlock filesystem rules target Linux 5.15+ and TCP connect restrictions target ABI v4 (Linux 6.7+). `taintlock run` warns on stderr about partial enforcement, naming the Landlock ABI the kernel reported, and rejects an unenforced ruleset. Hosted Linux CI covers unit and policy/schema tests. Standalone package and live host confinement remain unverified.
* **Reserved policy field:** `taint.sensitive_paths` is accepted and validated but not enforced: listing a path there does not block reads of it or taint the session. Use `sandbox.deny_read` to block reads of a file. On Linux, the Landlock rules grant the whole workspace and do not carve denied files out of it, so workspace files such as `.env` are kernel-denied on macOS only. See [THREAT_MODEL.md](THREAT_MODEL.md).
* **Auth modes & live vendor limits:** No live vendor subscription or authenticated model completion is shipped or verified. `api-key` mode vaults configured API keys as opaque handles in local offline fixtures. `oauth-compat` mode is experimental and **unsupported for live fresh login and token renewal** inside TaintLock's current read-only confinement and minimal host allowlist; local signed-in status alone does not establish live wrapped compatibility, and `doctor` / `wrap --dry-run` emit an explicit warning without checking credentials or accounts.
* **Native vendor hook/approval interfaces:** Documented native interfaces (e.g., Codex CLI, Antigravity CLI) have fail-open failure modes, do not by themselves prove vendor-side enforcement via local hooks alone, and no live vendor adapter ships in this repository.
* **Pending-store confinement & audit hardening:** Seatbelt/Landlock write confinement of the pending store and simulated mock sink is **unverified**. Audit write failures can interrupt an operation or cause a denial. See [audit limits](THREAT_MODEL.md#3-audit-integrity-model).
* **WebSocket / pinned TLS hosts:** HTTP/1.1 `Upgrade` requests return `501 Not Implemented` on `intercept_hosts`; hosts that require opaque TLS tunneling (such as certificate-pinned registries) belong in `tunnel_hosts` and can never receive injected secrets.

## Security and License

* Vulnerability reporting: [SECURITY.md](SECURITY.md)
* License: [Apache License, Version 2.0](LICENSE)
