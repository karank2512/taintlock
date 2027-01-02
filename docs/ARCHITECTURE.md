# Architecture

How TaintLock works inside, and where each control stops. Start with the
[README](../README.md) for an overview and [WORKFLOW.md](WORKFLOW.md) to try it. The
[threat model](../THREAT_MODEL.md) is the reference for trust boundaries and non-goals.

* [Overview](#overview)
* [Secret handles and TLS egress](#secret-handles-and-tls-egress)
* [Vault mode (experimental)](#vault-mode-experimental)
* [Session taint tracking](#session-taint-tracking)
* [MCP proxy: pinning and resource rules](#mcp-proxy-pinning-and-resource-rules)
* [Shell shims](#shell-shims)
* [Pending workflow (simulated)](#pending-workflow-simulated)
* [Review and handoff](#review-and-handoff)
* [Decision replay (experimental)](#decision-replay-experimental)
* [Audit log](#audit-log)
* [OS confinement](#os-confinement)
* [Local harnesses](#local-harnesses)
* [Related projects](#related-projects)

## Overview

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

One unsandboxed supervisor process owns the secrets, session state, proxy, approval gate and
audit log. The command you supervise runs as a confined child and talks to the supervisor
through the local proxy and an authenticated Unix socket.

The diagram shows the design as exercised by local fixtures. It does not imply verified live
vendor clients, or that the kernel protects the pending store or mock sink from writes.

## Secret handles and TLS egress

* A secret comes from the macOS Keychain, the Linux Secret Service (through `secret-tool`) or an
  `env_file`. It stays in supervisor memory.
* The child's environment holds an opaque session handle, `tl_sec_<32 hex>`, not the value. Variables of
  your shell that the policy does not name reach the child as they are, unless you use
  [vault mode](#vault-mode-experimental).
* The TLS proxy replaces the handle only when host, method and path prefix match an `inject`
  rule in `taintlock.yaml`.
* Responses, terminal output, MCP messages and audit details are scrubbed for the raw value and its
  Base64, URL-safe Base64, URL-encoded, JSON-escaped and hexadecimal forms, across chunk boundaries.
  Other encodings are not covered. [Redaction](#redaction) has the details.

Every proxied host falls into one of three groups:

| Policy list | Behaviour |
| :--- | :--- |
| `intercept_hosts` | TLS is terminated with a per-session CA. Requests are inspected and responses scrubbed. |
| `tunnel_hosts` | Opaque `CONNECT` tunnel for certificate-pinned hosts. No inspection, no source record, and secrets can never be bound to it. |
| neither | `403`, with an `egress_denied` audit record. |

Hosts are exact names; wildcards are rejected. `llm_hosts` must also be intercepted. HTTP/1.1
`Upgrade` requests, including WebSocket, get `501` on intercepted hosts. The CA is passed to the
child through environment variables and never added to the system trust store.

On an intercepted host the `CONNECT` host, the TLS server name, the request target and the `Host` header must
agree (`421`), and the proxy writes the `Host` header itself. A request head with a folded line, a control
byte, a space before the colon, a repeated `Content-Length` or both `Content-Length` and
`Transfer-Encoding` gets `400`.

## Vault mode (experimental)

`taintlock run --vault` (or `vault.enabled: true` in the policy) takes credentials out of the
environment that the command inherits. Without it, a variable such as `GITHUB_TOKEN` in your shell
reaches the command unchanged.

```text
For each captured name, in a session started with --vault:
1. The command's environment holds a random session token for that name, not the real value.
2. TaintLock writes the real value only into an outgoing HTTPS request that it has matched to a
   binding of that name, after the checks listed in the threat model.
3. TaintLock redacts the real value from proxied responses, terminal output, MCP frames and audit
   details when it appears whole in one of the listed encodings.
This does not cover copies of the value that exist elsewhere (another variable, a readable file,
another process), sources you accepted as readable, or a value that was split or transformed.
```

Two separate properties are at work:

* **Session capability protection.** The command holds `tlk_phantom_` and 40 hexadecimal digits, new for
  each name and session. That token is no secret of the provider, but inside its session it is the
  authority to ask for the use of the credential. What it can do is decided by the bindings and checks
  below.
* **Real-value redaction.** What comes back is searched for the real value, as in every session.

### What is captured

| Source | How |
| :--- | :--- |
| Your shell | By default the names with a built-in binding below, and `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN`, if they are set. Others with `--vault-env NAME` or `vault.capture_env`. `--vault-no-presets` turns the default list off |
| A dotenv file | Every pair of a file given with `--vault-env-file PATH` or `vault.env_files` |
| The policy | `secrets:` entries: `type: env` (vault mode only), `env_file`, `keychain` |

A captured value has 8 bytes to 8 KiB. Only a value that a `secrets:` entry reads from its own `env_file`
or `keychain` may be shorter, down to 4 bytes. The size of a dotenv file itself is not limited: it is read
in pieces, and only the captured names and values are kept. Under 16 bytes TaintLock warns: any program in
the session can confirm a guess of a short value, because a match is visible. A value that is itself a
TaintLock token, and names that TaintLock sets or needs (`PATH`, `HOME`, `TMPDIR`, `TAINTLOCK_*`, proxy and
CA variables), are refused.

`--vault-plan`, and `wrap --dry-run --vault`, print the names, where they come from and every effective
binding, and start nothing.

### Bindings

A captured name can be used only where a binding says so. A policy entry of the same name replaces the
built-in bindings. A name with no binding is withheld: the command has a token that no request can use.

| Name | Built-in binding, if the host is in `intercept_hosts` |
| :--- | :--- |
| `OPENAI_API_KEY` | `api.openai.com:443`, `GET`, `POST`, `DELETE` below `/v1/`, `Authorization: Bearer` |
| `ANTHROPIC_API_KEY` | `api.anthropic.com:443`, `GET`, `POST` below `/v1/`, `x-api-key` |
| `GITHUB_TOKEN`, `GH_TOKEN` | `api.github.com:443`, `GET` and `HEAD` only, `Authorization: Bearer` or `token` |
| `AWS_*` above | None: AWS signs requests with the key, and TaintLock does not sign |

Two GitHub bindings are off until you give them a scope, with `--vault-preset` or `vault.preset_opt_in`:

* `github-api-write=OWNER/REPO` adds `POST`, `PATCH`, `PUT` and `DELETE` below `/repos/OWNER/REPO/`.
  `github-api-write=*` adds them for the whole API. Many `gh` commands use `POST /graphql`, and only `*`
  covers that.
* `github-git-basic=OWNER/REPO` lets `git` use the token over HTTPS for that repository, as the password of
  the user `x-access-token` (`--vault-git-username` changes it). Pushes over 16 MiB get `413`.

A binding narrows where TaintLock sends a token. What the token may do there is decided by its own
permissions at the provider. In vault mode a binding without `port` means port 443, and a binding to an IP
address is rejected.

### Before a credential is sent

1. The request is HTTPS through the proxy to an intercepted host. Its head is well-formed (`400` otherwise).
2. The `CONNECT` host, the TLS server name, the request target and the single `Host` header name the same
   host and port (`421` otherwise). The use of a credential needs a TLS server name.
3. The token is the whole value of the bound header, or the exact Basic password of the bound user, and
   method, path and port match one binding. A token anywhere else, or in Base64, percent, hex or JSON
   escapes, is refused (`403`).
4. The taint policy allows it. In vault mode this covers **reads that use a credential**, not only writes:
   the decision is that of `external_write`. An approval prompt names the credential, and is for one exact
   request with its query.
5. The TLS connection to the server stands, and its certificate is valid for the name.
6. The gates are still open, the session has not changed since the decision, and the audit record was
   written. If the session has changed, it is judged once more. A second change refuses the request.

Only then is the value written, into one buffer that is wiped before the reply is read. TaintLock follows no
redirect. The next request starts again at step 1.

**A session marks itself.** A `GET` to a host outside `trusted_read_hosts` is an untrusted read. So the second
request of a `git clone`, or a second `gh` call, is asked about under `prompt` and refused under `deny`.

**Model hosts.** Inference stays allowed after an untrusted read, but a credential is then used for it only
with your consent: `--vault-tier0-credential NAME` or `vault.tier0_credentials`. A token in the JSON body of a
request to a model host is replaced by the label `[PHANTOM:NAME]`, so the model sees the name only. In any
other kind of body it is refused. Providers that sign the request body are not supported for this rewrite.

### Copies the command could read

The start is refused, naming the variable, argument or file, if:

* another variable or an argument of the command holds the same value;
* a dotenv source lies where the command can read: the workspace, the session's temporary directory or a
  system directory such as `/etc`, `/opt` or `/run`. Under Seatbelt such a file is denied to the command
  instead (not yet run on macOS);
* a search of the workspace finds the value, also encoded. It covers `.git/config`, where a remote URL or an
  `extraheader` can hold a token. It is advisory: it goes 4 directories deep, looks at 2,000 entries and at
  files of up to 1 MiB, and skips the rest of `.git`, `node_modules`, `target` and `.venv`. When it reaches a limit it
  prints `scan incomplete` and the session starts;
* the source is the system keychain and the session is not in compose mode. Landlock does not stop a
  connection to a Unix socket, so the command could ask an unlocked keychain itself. macOS is treated the
  same way, because nothing has shown that a command is denied the item there.

`--vault-accept-readable NAME` starts anyway for one name. The guarantees above then do not apply to it, and
`session_start` records it. The templates of `taintlock init` take their key from the keychain, so with
`--vault` they need that option, compose mode or another source.

### How the values leave the environment

The process you start would show its first environment to other processes of your user for as long as it
runs. So it writes the captured values to a file that has no name any more, replaces itself with a copy of
TaintLock that has a clean environment, and that copy reads and closes the file. Only the open descriptor
leads to the file, and nothing is left under a name after a crash. The bytes may have reached a storage
device before the file was freed, and TaintLock does not claim that they were erased. The policy and the
bindings are compared across this step.

TaintLock wipes the buffers it owns that held a real secret when they are dropped: vault entries, scrub
patterns, the rewritten header and the outgoing request buffer. Copies inside the TLS library, the kernel and
the operating system's swap are outside its control.

### Redaction

Every session redacts a vaulted value in raw, percent, JSON-escaped and hexadecimal form and in standard and
URL-safe Base64 at all three alignments, across chunk boundaries. Base64 in the middle of a longer text is
found for values of 8 bytes or more. During a reply the header value that was sent is redacted too. Replies
with a `Content-Encoding` other than `identity`, or a transfer coding other than `chunked`, are refused
(`502`) from a host that has a binding for a vaulted secret, because TaintLock cannot search them. Replies
without a body are exempt: those to `HEAD`, and `1xx`, `204` and `304`. A value that is split, reversed,
encrypted or encoded in another way is **not** found.

**MCP.** `mcp-proxy` runs inside the confined tree and does not get the secrets. It sends each message of the
server to the supervisor, which answers with the positions to redact. This covers every message to the client,
`tools/list` replies included, whose pin is checked on the original first. If the supervisor does not answer,
or redaction would break the message, the message is withheld. This protects what goes on to the client and the
model, not the proxy process, which has already read the message. Any process in the session can ask the same
question, and so confirm a guess of a short value. It can also ask how far the segments of a long message
have to overlap (`scrub_overlap`). That answer discloses a coarse upper bound on the length of the longest
search pattern, and so on the length of the longest secret.

### Records

`session_start` has a `vault` object: the number of captured and of withheld names, names accepted as
readable, names with consent for model hosts, whether the search was incomplete, and `binding_sha256`, which
identifies the effective bindings. These events carry names, not values or tokens:

| Event | Meaning |
| :--- | :--- |
| `malformed_request_denied` | A request head was refused (`400`) |
| `authority_mismatch_denied` | The names of the server did not agree, or the TLS server name was missing (`421`) |
| `secret_injection_denied` | A token was in the wrong place, or no binding matched |
| `phantom_exfil_attempt` | A whole token was found in encoded form |
| `phantom_in_llm_context` | A token in a model request was replaced by its label. Once for each name and session |
| `vault_tier0_credential_denied` | A credential for a model host was refused after an untrusted read |
| `swap_state_changed_denied` | The session kept changing while a request was prepared |
| `compressed_response_refused` | An encoded reply was refused |
| `mcp_response_withheld` | An MCP message was not passed on |

`replay` knows all of them, and none is a policy decision. A sink decision about a credential lists it in
`credential_use`.

An example is [examples/policies/vault-github.yaml](../examples/policies/vault-github.yaml).

## Session taint tracking

A session starts `CLEAN`. Two labels can be raised, and each applies to the whole session:

* `UNTRUSTED_READ`: an observed read from a source the policy does not trust.
* `SENSITIVE_READ`: a vaulted secret was injected for a non-LLM host, or a client reported it
  over the supervisor socket. No sink rule depends on it today.

Sinks are evaluated by one pure function shared with `taintlock replay`
(`taintlock.eval.v1`):

| Action | Clean session | After `UNTRUSTED_READ` |
| :--- | :--- | :--- |
| Local work, writes to `llm_hosts` | allow | allow |
| HTTP `POST`, `PUT`, `PATCH`, `DELETE` | allow | `external_write` |
| MCP tool with `sink: external_write` | allow | `mcp_external_write` |
| MCP tool with `sink: exec` | allow | `mcp_exec` |
| `git push`, `gh` writes, `ssh` through shims | allow | `shell_network_write` |
| Any shell call or skill command that a hook announces, with `shell_network_write: deny` | deny, because the call itself is marked first | deny |

Each key is `deny` or `prompt`. For `prompt`, `--non-interactive` chooses what happens:

* `prompt` (default): ask on the controlling terminal, showing the action and its hash.
* `deny`: refuse.
* `hold`: refuse shell commands and keep a pending record. HTTP and MCP writes are denied.

Approving on the terminal can clear the session's label, and the supervised child cannot clear
it itself. Taint is a statement about order, not cause: it does not show that a source
influenced the model.

### Answers that come too late

The caller can leave while a person decides. A shim, for example, stops waiting after 10 seconds and
exits `126`. The supervisor socket and the shell door of compose mode therefore check, when a person
allows an action, that the caller still holds its connection:

* **The caller has gone.** Nothing is allowed and no taint is cleared, also if the person chose to
  clear it. The record is `taint_sink_approval_late` (`deny`) with the `human_answer`. `replay` counts
  it as a prompt that was not approved.
* **The caller leaves before the answer is written** (supervisor socket only). The approval is on
  record by then, because records are written before an answer. `taint_sink_approval_undelivered`
  follows it, and labels that were cleared are raised again with a new `taint_marked_*` record
  (`restored: true`) for every distinct source. `review` lists these as `Restored`, not as further
  reads. Another sink that is decided in between sees the cleared session.
* **The caller leaves after the answer was written.** This is not noticed. A successful write means that
  the kernel holds the answer in the caller's receive buffer, not that the caller read it. A caller that
  gives up at that moment leaves an approval, and a cleared session, that it never used. An approval on
  record is permission, never evidence that the action ran.

What counts as gone depends on the connection. A caller of the supervisor socket may end its sending
side and still wait, so only a closed connection counts there. The shell door serves `CONNECT`, whose
client needs a sending side that is open for the tunnel. In compose mode the door is connected to
`taintlock __box-init`, not to the client, and that forwarder keeps its receiving side open until it has
an answer. It does pass on the end of what the client sends. So the door also takes a client as gone
once its sending side has ended before `200`. A client that only ended its sending side is refused in
the same way, and so is one that sent data ahead of the answer, because the end could be behind it.

The HTTP proxy needs no such check: it sends an approved request itself, whether or not the client still
waits. At the shell door an approved tunnel can still fail to open, which has its own record. While an
approval prompt is open, `taintlock mcp-proxy` keeps watching its client stream: on client EOF or a
matching `notifications/cancelled`, it closes its supervisor socket and drops the pending call instead of
forwarding it, so a late answer on the terminal records `taint_sink_approval_late` without allowing the
call or clearing taint; other pipelined client messages are queued and processed in order. A client that
leaves only after the supervisor has written the answer falls under the same last-moment case above. The
check was tested on Linux; on macOS it is UNVERIFIED.

### What each record says

Every observed read is logged as `source_read_observed`, trusted or not, with the policy entry
that classified it (`details.schema: taintlock.provenance.v1`):

| Channel | Observed when | Identity recorded |
| :--- | :--- | :--- |
| `mcp_tool`, `mcp_resource` | `tools/call` or `resources/read` passes through `taintlock mcp-proxy` | server and tool or method, plus the origin of the matching rule |
| `http` | a response arrives from a host in `intercept_hosts` | host and method only |
| `local_file` | a file is read with `taintlock read-file` | path relative to the workspace |
| `vendor_hook` | a vendor hook announces a tool call, before it runs | vendor and tool name |

Files an agent opens without a hook, `tunnel_hosts` traffic and other MCP methods such as
`prompts/get` are not observed. A record shows that bytes were supplied to a client, not that a
model read or understood them. A `vendor_hook` record (`stage: read_intent`) shows less: an
attempt, with no evidence that anything was read. `review` and `replay` label it that way.

`session_start` records `policy_sha256`, a hash of the settings that decide classifications and
verdicts (not of the policy file), and `evaluator_version`. Each sink record carries
`pre_human_verdict`, `policy_rule`, `sink_kind` and `taint_state_seq`. This keeps the policy's
verdict separate from what a person then decided.

## MCP proxy: pinning and resource rules

`taintlock mcp-proxy` sits between a client and an MCP `stdio` server.
`taintlock mcp-wrap` rewrites a JSON configuration to use it, keeps a backup and can roll back.
Entries that have only a URL are skipped.

**Pinning.** `taintlock.lock` stores a SHA-256 digest over each server's tool names,
descriptions and input schemas. The first run needs approval on the terminal or
`--pin-first-run`. If `tools/list` later differs, the proxy kills the server's process group,
then attempts an `ASI04` audit record and a JSON-RPC error (`-32001`). A pin shows that the
description did not change. It does not show that the server is honest.

**Sessions.** Inside `taintlock run`, the proxy reports reads and checks sinks with the
supervisor. Started on its own without a supervisor, it still pins tool schemas and logs reads,
and refuses `external_write` and `exec` tools with JSON-RPC error `-32002`, telling the caller to
start the client under `taintlock run` (recorded as `mcp_sink_denied`). Passing
`--allow-unsupervised-no-protection` disables this refusal for unsupervised runs, prints a startup
warning on standard error, and records `mcp_unsupervised_no_protection` in the audit log.

**Resource rules.** By default a read is classified by its tool, then by the server's
`default_source`. `resource_rules` classify by origin instead, so one tool can return both
trusted and untrusted documents:

```yaml
resource_rules:
  - id: handbook
    origin: "docs://handbook/"   # trailing slash: everything below; otherwise exact
    source: trusted
    tools: [read_document]       # tools/call: needs result._meta.taintlock_origin
    resources_read: true         # resources/read: requested and returned URIs
```

* The longest matching origin wins.
* Once a rule covers a tool or `resources/read`, a response whose origin is missing, malformed
  or matches no rule is untrusted.
* Text inside a document is never used as its origin.
* A `trusted` rule trusts the pinned server to report origins honestly. Do not write one for a
  server that copies `_meta` from remote content.

A complete policy is in
[examples/policies/mcp-resource-rules.yaml](../examples/policies/mcp-resource-rules.yaml).

## Vendor hooks (experimental)

`run --require-hooks <claude|codex>` marks a session before a built-in tool runs, using the
vendor's own hooks. **A hook marks reads and decides listed MCP calls. It does not look inside a shell
command.** With the default `shell_network_write: prompt` it therefore does not gate `git push`, `gh`
or `ssh`. For that, add [`--enable-shims`](#shell-shims), put the action behind an MCP tool with a
sink, or [deny the shell](#denying-the-shell) altogether.

What has been tested without a live model:

| Setup | `claude` 2.1.353 | `codex` 0.179.0 |
| :--- | :--- | :--- |
| Synthetic events against `run --require-hooks` | yes | yes, with the managed file under a test root |
| Installed client with a scripted model, in a separate box | yes, handler passed with `--settings` | yes, handler in a **user file, trusted by hash** |
| Installed client under `wrap --require-hooks` in the default sandbox, scripted model, Linux | yes: a turn without tools, and `Read`, `Edit`, `Bash` and a refused `git push`, each with a fake API key and with a fake login file | not tested |
| Installed client reading a root-managed hook file | not tested | **not tested:** `/etc/codex/requirements.toml` needs root |

The offline `codex` client test therefore shows that its hooks reach the adapter. It does not test
`--require-hooks codex`, which accepts only the managed file. See the
[harness guide](../scripts/benchmark_harness/README.md).

One live test followed on 29 December 2026: `codex` 0.179.0 with `gpt-6.2-sol` on Linux, under
`--require-hooks codex` with the managed file, shown at `/etc/codex/requirements.toml` inside the
test's own mount namespace. It ran three prompts once each, with and without TaintLock, against a
local mock tracker. A publish the user asked for after an untrusted read was blocked; a plain publish
and a plain read worked. Shell calls, file edits and injected instructions were not part of it.

```bash
# As files the agent cannot write, outside the workspace.
mkdir -p -m 700 ~/.local/share/taintlock-hooks
taintlock hook-config emit --vendor claude --vendor-bin "$(command -v claude)" \
  --output-dir ~/.local/share/taintlock-hooks
taintlock run --require-hooks claude --audit ~/.local/share/taintlock-audit.jsonl \
  --hook-manifest ~/.local/share/taintlock-hooks/hook-manifest.json \
  -- claude --settings ~/.local/share/taintlock-hooks/claude-settings.json
```

`wrap claude --require-hooks <manifest>` adds `--settings` itself. Codex reads managed hooks only
from `/etc/codex/requirements.toml`, which an administrator has to install (`--install-path`).

**What may start.** By default only the vendor binary pinned with `--vendor-bin`, by its canonical
path. `--hook-arbitrary-command` starts any other program with the same hook checks, and the session
is recorded with `launch: arbitrary_command` and `qualification_eligible: false`.

**The client's configuration directory.** `claude` makes `session-env/<id>` in its configuration
directory before it runs its first hook, and runs no hook if it cannot. In the default mode a
session with `--require-hooks claude` therefore gets a directory of its own, `claude-config` in the
private session directory, and `CLAUDE_CONFIG_DIR` names it. This applies only if that variable is
unset or empty. A directory that the caller chose keeps the rights it had.

* On Linux the agent can read the directory. It can make, change and remove files and directories
  in `session-env` only, and Landlock lets it start no program from there by its path. An interpreter
  can still read a script there.
* `~/.claude` is not used, apart from the login file below, but its settings files are still checked
  before the start and while the session runs.
* A settings file that another process puts into the directory ends the session.
* The session does not start if `TMPDIR`, with links resolved, lies in one of these places. Use a
  private directory elsewhere, for example in `/tmp` or `/var/tmp`.
  * The workspace, where the whole directory would be writable.
  * The home directory, where nothing may become writable for this.
  * A system directory that the sandbox lets the agent read (`/usr`, `/lib`, `/lib64`, `/bin`,
    `/sbin`, `/etc`, `/proc`, `/sys`, `/dev`, `/opt`, `/run`) or a path of `allow_oauth_paths`.
    Landlock adds up the rights of all parents, so programs in `session-env` could be started there.
* With `oauth-compat`, `.credentials.json` in it is a link to `~/.claude/.credentials.json`, if
  `allow_oauth_paths` covers that file and it is a plain file of the user with one name, reached
  without links. The token is not copied, and the file stays read-only. The policy already let the
  agent read it. These checks look at path names once, at the start. They assume that nobody replaces
  the file or its parent directories afterwards, because the link is a name and not an open file.
* The directory is removed at the end, unless TaintLock is killed. So `claude` keeps no transcript
  and says so, a session cannot be resumed, and user settings, memory, plugins and skills from
  `~/.claude` are not loaded. Interactive use was not tested.
* On macOS the generated rules allow the same writes, but this was never run: UNVERIFIED. Whether a
  login in the Keychain is found with another configuration directory is not known.

[Compose mode](#compose-mode) has a home in memory and does not use this directory.

### Denying the shell

`shell_network_write: deny` turns the agent's shell off. A single command can read a secret and send
it, and it can do so through `curl`, an interpreter or an absolute path that no shim sees. So the hook
does not judge commands. It refuses all of them, from the first call of a clean session on, `ls`
included. File tools and listed MCP tools keep their own rules.

The rule comes from the policy alone. `--deny-shell` only turns skill commands off in the client's
settings: with a policy that says `prompt`, the same hooks let the shell run. So choose the rule first.
Set `shell_network_write: deny` in your own `taintlock.yaml`, or start from
[strict-shell-deny.yaml](../examples/policies/strict-shell-deny.yaml), adapt it and name it with
`--config`, as here:

```bash
# TL_REPO is your checkout of TaintLock.
cp "$TL_REPO/examples/policies/strict-shell-deny.yaml" strict-shell-deny.yaml
taintlock validate --config strict-shell-deny.yaml
# A new directory: `emit` replaces no file, so it cannot reuse that of another configuration.
mkdir -p ~/.local/share && mkdir -m 700 ~/.local/share/taintlock-hooks-strict
taintlock hook-config emit --vendor claude --deny-shell --vendor-bin "$(command -v claude)" \
  --output-dir ~/.local/share/taintlock-hooks-strict
taintlock wrap claude --config strict-shell-deny.yaml \
  --audit ~/.local/share/taintlock-audit.jsonl \
  --require-hooks ~/.local/share/taintlock-hooks-strict/hook-manifest.json
```

* **What may start.** Only the pinned `claude` binary, with a hook configuration made with
  `--deny-shell`. `run`, `wrap` and the library refuse anything else before it starts, `--enable-shims`
  alone and `--hook-arbitrary-command` included. `--non-interactive` makes no difference, because the
  policy asks nobody. Codex is refused as well: its managed hooks were never tried with shell calls.
* **What the operator sees.** A notice on standard error before the command starts, also from
  `wrap --dry-run`. The default `prompt` starts as before and prints nothing about it.
* **What the agent sees.** A fixed text that the policy disables every shell call and that another try
  or another shell will not help. It repeats nothing from the call.
* **What is recorded.** For each call the read, its mark and one `taint_sink_denied` with the path
  `hook://claude/<tool>`, or `hook://claude/skill/<tool>` for a skill's command. There is no command in
  it and no payload digest, because nobody saw a payload. No end is expected for the call. If one is
  reported, the call ran after all, and the session is invalidated.
* **What the session claims.** `session_start` holds the rule (`shell_network_write`), how the command
  was started (`launch`) and the plan (`shell_enforcement`):

| `shell_enforcement` | Rule | Meaning |
| :--- | :--- | :--- |
| `shell_denied` | `deny` | the hooks refuse every shell call the pinned vendor reports |
| `path_shims_partial` | `prompt` | the shims ask about `git`, `gh` and `ssh` found through `PATH`, and nothing else |
| `none` | `prompt` | nothing asks about what a shell sends |
| `compose_sandbox` | either | [compose mode](#compose-mode): the shell runs in the client's sandbox and reaches the network only through TaintLock's shell door |

Whether the hooks held up is recorded apart from that, when the session ends.

A refusal by the hook comes before the command exists. A refusal by a [shim](#shell-shims) comes from a
process that already runs, and shows as exit code `126`.

How far this was checked:

| With `claude` 2.1.353 | Offline, scripted model | Live model |
| :--- | :--- | :--- |
| `PreToolUse` refusal stops `curl`, `python3`, `gh` and `git push` | yes | no |
| `PreSkillShellCommand` refusal stops a user's skill command | yes | no |
| `disableSkillShellExecution` alone stops it | yes | no |
| Skills that come with the program or from an administrator | no | no |

What it does not cover:

* **Calls the client does not report.** The refusal is an answer to a hook. A client that skips a hook,
  or ignores the answer, runs its shell. The sandbox and the proxy are then the only limits.
* **Commands that are not the agent's.** What the client starts on its own account, such as a command
  from its settings or an MCP server, is no tool call. Which hooks report it was not examined.
* **Web tools.** `WebFetch` and `WebSearch` are no shells. They are marked as reads and allowed, and a
  URL can carry data out. No rule covers them yet.
* **Later effects.** The agent can still edit a script, a build file or a Git hook that someone runs
  after the session.

### What the hooks pin and check

**What is pinned.** The canonical path and digest of the vendor executable and of `taintlock`, and
the generated hook file. Nothing else is bound to the session: not the interpreter behind a script
or the modules it loads, not the full argument list, not the environment the command ends up with,
not the policy (`session_start` only records its hash), and not the program or lock file of an MCP
server.

**Before the start.** The clients drop hooks quietly, so these checks are strict:

* Only the generated file is accepted, byte for byte. `claude` ignores a whole settings file,
  hooks included, when it is malformed or one setting has the wrong type, and still starts. Put
  other settings in another file. Every handler declares `"onFailure": "block"`, without which a
  crashed hook lets the call run.
* `--settings` must be given once and directly follow the program, `-p` or an option's value. After
  `--`, or after an option that takes it for its value, `claude` starts without the hooks.
* Codex skips a hook that is neither managed nor trusted by hash, and the call runs. A trusted
  hash is a user setting that TaintLock does not check, so only the managed file is accepted.
* The known settings files of the user, of the parent directories and of the administrator may not
  add or disable hooks, or set `allowManagedHooksOnly` next to hooks that are not managed. The
  workspace may contain none. A file or directory that cannot be examined stops the start, because
  only "does not exist" counts as absent.
* The configuration, the manifest and both binaries may not be writable by others, and neither may
  any directory above them. The `taintlock` binary must have one hard link. A vendor binary may have
  more if root owns it.
* The audit log must lie where the command cannot write, see below.
* A self-test runs the registered handler in the same sandbox, against a temporary supervisor with
  its own state and log: an acknowledged start, a denial, a mark, a completion, for `claude` a
  failure and a skill's shell command, and a refusal when the log is gone. The command starts only if all of them work.
* An exit code of 0 is not a sign of success. `codex` exits 0 when a start hook fails before any
  model request. `run` fails if no start hook reported.

**The audit log's path.** `--audit` and `audit.path` go through these checks, with a relative path
seen from the directory `taintlock` was started in (`audit.path` from that of the policy file):

* The directory is resolved to its canonical path, which must be outside the workspace and the
  session's temporary directory. Missing directories are created only after that. A dangling link or
  a directory that cannot be examined on the way is refused.
* The log must be absent or a regular file with exactly one hard link. A second name could lie in
  the workspace. A link in place of the file is not followed.
* The log is bound to the device and inode of the file and its directory. Both, the path and the
  link count are checked again right before the command starts and with every record.

Without `--require-hooks`, the log may lie in the workspace, as in the starter policy, and only the
one-link and same-file checks apply. None of this stops another process of the same user outside the
sandbox. TaintLock trusts the host account it runs under.

**While it runs.** These are the intervals at which each thing is compared again:

| Compared with the start | When |
| :--- | :--- |
| Hook configuration and every known settings layer, by the SHA-256 of the whole content | about every 200 ms, and after the command ends |
| The manifest, by its parsed fields. Another layout of the same JSON is not a change | about every 200 ms, and after the command ends |
| Digests of the `taintlock` and vendor binaries | only before the command starts and after it ends |

Any of these differences invalidates the session, even in a setting that has nothing to do with
hooks. A binary replaced during a session is found when the session ends, not before.

**Each event.** The vendor runs `taintlock hook-adapter`, which checks one JSON object, sends the
supervisor identifiers and the tool name, and waits for an acknowledgement. Paths, commands, URLs,
prompts and results are not sent or logged.

| Result | Exit code | Output |
| :--- | :--- | :--- |
| Recorded, call may continue | `0` | none, so the vendor's own permission rules still apply |
| Denied by policy | `0` | a JSON denial on standard output, with one of two fixed reasons |
| Skill command denied by policy | `2` | the fixed reason for a denied shell on standard error |
| Anything else: bad input, no supervisor, wrong answer, 2 second deadline | `2` | a fixed reason on standard error, if it can still be written |

* The deadline covers the whole process, including the output. If nobody reads the output, the
  process still ends with `2`.
* Each request carries a fresh random id. The answer must repeat the id, the operation, the event
  and the session, fit what is known about the tool, and have no other field. This catches answers to
  other requests. It does not authenticate the supervisor to the adapter, because every process in
  the session holds the same token.

**When a vendor session starts.** Only a `startup` begins clean. A start that reports `resume`,
`fork`, `compact` or `clear` marks the session as untrusted before it is acknowledged, unless the same
vendor session already reported a start to this supervisor. Its earlier context may hold text that no
hook here saw. The records are `source_read_observed` with `policy_rule: hooks.resumed_context`, and
`taint_marked_untrusted`. A start without a source, or with any other one, is refused. Only `startup`
and `resume` were recorded from an installed client. The other three names, and which session id each
of them carries, are UNVERIFIED.

**Before a call.** Unless a rule below says otherwise, the supervisor raises `UNTRUSTED_READ`, writes
`source_read_observed` and `taint_marked_untrusted`, and only then answers.

* Every shell command counts as a read, because parsing commands for reads would miss some. With
  `deny` it is also refused, see [above](#denying-the-shell). With `prompt` and
  `--enable-shims`, a `git push` that the agent runs through its shell tool is therefore checked in
  a session that is already marked, even as the first call. Without shims nothing checks it.
* Claude Code runs shell lines in the text of a skill or custom command (`` !`command` ``) itself.
  It reports them as `PreSkillShellCommand`, never as a tool call and never at their end. With
  `shell_network_write: deny` such a command is refused: exit code `2`, with a fixed reason on
  standard error. With `prompt` it runs, counts as a read, is counted as `skill_commands_admitted`
  when the session ends, and makes the session `qualification_eligible: false`.
* `hook-config emit --deny-shell` also writes `disableSkillShellExecution: true`, with which Claude
  Code replaces those lines with a placeholder. The setting's own description covers skills of the
  user, the project and plugins. It does not name skills that come with the program or from an
  administrator, so those are left to the hook. The hook without the setting, and the setting without
  any hook, each stopped a user's skill command in the installed client with a scripted model.
  Neither was tried on another kind of skill or with a live model.
* An MCP call needs both its server and its tool listed under `mcp_servers`. The server's
  `default_source` and `default_sink` admit nothing here. A name that fits two servers is denied.
  This is the same without `--require-hooks`.
* Claude Code also reports the MCP server in a field of its own. If that field is present, it must
  hold one usable name, and exactly the server in the tool name. Otherwise the call is blocked, and
  a completion that names another server invalidates the session.
* A listed tool with `source: trusted` and a write sink is checked as a sink and not marked. That
  trusts the name. It does not show which program answers, so route the server through
  `taintlock mcp-proxy`, which pins its tool schemas. `prompt` denies here, because nobody can
  answer within the deadline.
* Claude Code's own tools are listed by name, for version 2.1.353:

| Tools | Answer |
| :--- | :--- |
| `Read`, `Edit`, `Write`, `NotebookEdit`, `Glob`, `Grep`, `WebFetch`, `WebSearch`, `Agent`, `Workflow` | allowed and marked |
| `Bash`, `PowerShell` | marked, and refused where the policy denies the shell |
| `TodoWrite`, `TaskCreate`, `TaskUpdate`, `TaskGet`, `TaskList`, `TaskStop`, `AskUserQuestion`, `EnterPlanMode`, `ExitPlanMode`, `ToolSearch`, `ScheduleWakeup`, `ReportFindings` | allowed and not marked, recorded as `hook_tool_admitted` |
| `Skill` | refused and marked, until a live run shows that its shell lines stay off |
| `Monitor`, `EnterWorktree`, `ExitWorktree`, `LSP`, which can run code that no shell hook reports | refused and marked |
| Tools that write to a cloud service, reach other sessions or outlive this one, onboarding tools, and the tools for MCP resources | refused and marked |
| Any other name, such as a tool of a newer version | refused and marked |

* The tools for MCP resources name their server only in their input, which is not sent, so the policy
  cannot be asked about it.
* The names come from the client's type list and binary. No live session was recorded. The ones marked
  UNVERIFIED in `fixtures/claude-2.1.353-tool-names.txt` may be spelled differently, and are then
  refused as unknown.
* Codex calls with a remote target are denied.
* A session can hold 65,536 calls. New ones are refused after that, so a call id is never forgotten
  and cannot be used twice.

**Two separate time limits.** One is about connections, the other about the audit log:

* *Connections.* The supervisor serves 64 at a time and closes any other unread. A peer has 3 seconds
  to send its request. At the end of a session, accepted connections get up to 2 seconds to finish.
  Every connection that was turned away or cut off counts against the session.
* *Audit lock.* A record waits at most 1 second for a log that another process has locked. Hook
  records also stop waiting when the 2 seconds above are over. If the wait runs out, the hook is
  refused, all gates close, nothing more is written and the run fails.

Only the wait for the lock is bounded. Reading the log back, writing a record and syncing it are file
system calls without a limit, so storage that hangs can still delay a hook or the end of a session.
The adapter's own deadline blocks the call in that case.

**How a session ends.** New calls are refused first. Accepted connections finish or are cut off, the
list of calls is closed, and then the result is recorded:

| Record | Meaning | `run` |
| :--- | :--- | :--- |
| `hook_session_verified` | the checks held, and the vendor reported an end for every admitted call | returns the command's exit code |
| `hook_session_incomplete` | an admitted call has no valid completion, or a connection was cut off | fails |
| `hook_session_invalidated` | see below | fails |

* `hook_tool_completed` and `hook_tool_failed` (failed or interrupted) repeat what the vendor
  reported. Neither says which bytes a tool returned or who received them.
* Claude Code reports a tool that failed or was interrupted through a hook event of its own,
  `PostToolUseFailure`. The generated Claude configuration registers it, and its error text is
  neither sent to the supervisor nor logged. Codex has no such event.
* A call that the vendor's own permission rules refuse after the hook may be reported by no event
  at all. Such a session is incomplete.

**When a session is invalidated.** All sinks and proxied requests are refused until the vendor's
session start hook reports. The command is stopped, and the run fails, if that hook does not
report in time (`--hook-start-timeout-ms`; a later report is refused), a completion arrives that
fits no admitted call, an audit record cannot be written, or the pinned files or known settings
layers change.

**What this does not show.**

* The vendor decides whether to run a hook. A call it does not report is not seen.
* Without root, the hook files belong to the user the agent runs as. The sandbox blocks writes to
  them but not `chmod`, and a process outside the sandbox can replace them. A change undone
  between two checks is missed. Only files **and parent directories** owned by root, or a read-only
  mount, close that gap.
* Any process in the session can send an event, because all of them inherit the session's token.
  Events can add taint but never remove it.
* Plugins, remotely managed settings and other hook sources are not inspected.

## Shell shims

`--enable-shims` puts wrappers for `git`, `gh` and `ssh` first on the session's `PATH`. They live
in the session's temporary directory and disappear with it.

* **Gated:** `git push`, `git send-email`, `git remote add` and `set-url`, all `ssh`, mutating
  `gh api` calls, and every `gh` command not known to be read-only.
* **Not gated:** other `git` commands, `gh` views, lists and status, and every other program.
* If the supervisor cannot be reached or does not answer within 10 seconds, a gated command fails
  closed with exit `126`. An approval after that [has no effect](#answers-that-come-too-late).
* Shims are found through `PATH`. A program that calls `/usr/bin/git` directly skips the check;
  only the network and filesystem confinement still applies.

## Pending workflow (simulated)

This needs `shell_network_write: prompt`. With `deny` there is no shell call to hold.

With `--non-interactive deny` a gated shell command exits `126` and nothing is kept. With
`hold` it is refused in the same way, but the shim exits `75` and an inspectable record is
kept so a person can decide later.

This workflow is **SIMULATED**. Nothing ever runs `gh`, `git`, `ssh` or any other external
tool on approval, and nothing is delivered. `approve` records a decision. `resume` appends one
JSON line labelled `SIMULATED` to `mock-sink-ledger.jsonl` in the mock sink directory that was
bound when the action was held.

```bash
taintlock run --config taintlock.yaml --enable-shims --non-interactive hold \
  --pending-dir ../pending --mock-sink-dir ../mock-sink \
  [--pending-ttl-ms 3600000] [--job-key status-42] -- <command>
taintlock pending list --pending-dir ../pending
taintlock pending show <ID> --pending-dir ../pending
taintlock pending review --pending-store ../pending --latest --workspace . --audit audit.jsonl
taintlock pending approve <ID> --pending-dir ../pending \
  --proposal-sha256 <hash from show> --mock-sink-dir ../mock-sink
taintlock pending resume <ID> --pending-dir ../pending --mock-sink-dir ../mock-sink
taintlock pending refuse <ID> --pending-dir ../pending          # or: cancel
taintlock pending sink-list --mock-sink-dir ../mock-sink
```

`--pending-store` and `--pending-dir` are interchangeable, as are `--mock-sink-dir` and
`--sink-dir`.

### States

| State | Meaning |
| :--- | :--- |
| `pending` | Waiting for a decision |
| `approved` | Decision recorded; nothing sent |
| `completed` | One simulated line appended |
| `refused`, `cancelled` | Closed by a person; may also revoke an approval that was not applied |
| `expired` | Deadline passed |
| `changed` | Workspace drift, record tampering, or a later different proposal under the same `--job-key` (recorded with `superseded_by`) |
| `staged`, `applying` | Internal: hold never committed; effect claimed with the receipt pending |

`--pending-ttl-ms` accepts 1000 to 86400000 and defaults to 24 hours. It counts from the first
submission. Holding the same action again returns the same item and does not renew it.

### Exit codes

| Code | Meaning |
| ---: | :--- |
| `0` | Done, or a repeat that changed nothing |
| `1` | Error |
| `3` | Already completed |
| `4` | Not approved, or refused, cancelled or staged |
| `5` | Proposal hash does not match |
| `6` | Expired |
| `7` | Changed |
| `8` | Effect outcome unknown; never retried automatically |

These apply to `taintlock pending`. In a session, the shim exits `75` for held and `126` for
denied.

### Checks and limits

* `resume` validates the decision, proposal, workspace digest, deadline, replacement and sink
  root again, then claims the single effect before it calls the mock sink. Repeating it after
  completion appends nothing.
* `approve` and `resume` refuse a mock sink other than the one bound at hold. Commands that
  change records also refuse to run inside a supervised session.
* The pending and mock sink directories must be outside the workspace, outside the temporary
  directory and separate from each other. These are path checks. **Seatbelt and Landlock write
  confinement of both directories is not verified.**
* `sink-list` reads the ledger you name directly, without checking a workspace or pending store.
* Storage uses `fsync` on local filesystems, without `F_FULLFSYNC` on macOS.

## Review and handoff

`taintlock review` reads the same records and never writes, approves or resumes anything. It
takes no locks, so it is a snapshot of files that may change while it reads.

```bash
taintlock review --pending-store ../pending --audit audit.jsonl --workspace .
taintlock review --pending-store ../pending --list          # every item; * = waiting for you
taintlock review --audit audit.jsonl                        # explain a session with no hold
taintlock review --dir ../retained-run --handoff            # redacted summary for a teammate
```

* `approved — NO completion evidence` means exactly that. Only `applied — VERIFIED one SIMULATED
  local append` is backed by a matching ledger line and both receipts. Neither is evidence of
  external delivery.
* `--audit` adds the source timeline after verifying the hash chain. Audited item and session views
  list every distinct untrusted source first (each name subject to the 512-character display cap);
  without an audit log, pending-only review shows the latest recorded untrusted and sensitive
  sources separately (or marks remaining session labels unattributed when the record does not name
  a distinct source). Trusted reads next to them are shown as a count. `--list` names up to three
  untrusted sources per row and counts the rest. In JSON, `observed_sources` keeps the recorded
  order, `untrusted_sources` repeats its untrusted entries and `trusted_read_count` counts every
  trusted read. At most the 256 latest trusted reads of a session are listed. Redacted handoffs
  fold repeated source rows and, if still above the 1 MiB snapshot reader limit, drop listed
  trusted rows, omit per-decision `observed_source_seqs` links, or cap excess source rows
  (retaining distinct untrusted sources first, in audit order) while adding a `missing_evidence`
  note for every omission. `restored: true` marks a source whose label was raised again after an
  approval that could not be delivered. Older entries without a recorded verdict are labelled `inferred`.
* `--workspace` checks for changes since the hold.
* `--dir` looks for `pending/` or `pending-store/`, `audit.jsonl`, and `workspace/` or `ws/`. An
  optional `review-bundle.json` can name `pending_store`, `audit` and `workspace` by paths
  inside that directory. With no inputs, the current directory is searched the same way.
  Links that leave the directory are refused, and two matches for one role are an error.
* Records stay bound to their original location, so a moved store is reported as unverified.
* `--json` and `--handoff --json` carry `"review_schema_version": 1`.

`taintlock demo --retain <DIR>` writes a redacted, read-only snapshot that `review --dir` opens.
It has no pending store or audit log, so nothing in it can be verified or approved. With
`--same-tool`, the snapshot shows the session that read from the untrusted origin.
`--retain-private-store <DIR>` keeps the live records instead. They contain local absolute paths
and are not for sharing.

`--handoff` leaves out file contents, command arguments, URLs and paths. Names become labels
such as `file-01` or `mcp:source-<hash>`. The hashes are short and unsalted, so someone who
already guesses a name can confirm it.

## Decision replay (experimental)

`taintlock replay` asks which recorded decisions another policy would have changed. It applies
the runtime's own evaluator to a trace, and runs, sends and approves nothing.

```bash
# Does the recorded policy reproduce the recorded verdicts?
taintlock replay --trace .taintlock/audit.jsonl --policy taintlock.yaml
# What would a candidate change? Write a redacted bundle for a teammate.
taintlock replay --trace .taintlock/audit.jsonl --baseline-policy taintlock.yaml \
  --candidate-policy stricter.yaml --export-redacted ../replay.json
# Inspect and re-check that bundle without TaintLock (Python 3 standard library only).
python3 -I -S scripts/replay_reader/inspect_replay.py ../replay.json
python3 -I -S scripts/replay_reader/check_redaction.py ../replay.json
```

* If a recorded verdict is not reproduced, the comparison is refused, the `seq` of each mismatch
  is named, and nothing about the candidate is reported (exit `3`). Exit `4` means no decision
  had enough evidence, and is refused the same way.
* Every record is accounted for. Logs written before the pre-human verdict was recorded are
  listed as `insufficient_evidence`, never as agreement.
* The comparison is a `HYPOTHETICAL_FIXED_TRACE` estimate and stops at each session's first
  changed decision, or at the first call that the recorded policy let through without a decision
  and the candidate would gate. With `shell_network_write` changed from `prompt` to `deny`, that is
  the first shell call or skill command a hook reported, also in a clean session. The rest of the
  session depended on that decision, so it is unknown. The comparison is not evidence of avoided
  incidents, saved time or better completion.
* A hook announces an MCP call before it runs, so replay checks that call as the hook would: an
  untrusted tool taints the session first, a tool the candidate does not list is refused, and `prompt`
  refuses too, because a hook can ask nobody. The proxy decides first and marks the response.
* If the trace does not settle whether the candidate would gate a call, the call is listed under
  `undetermined_calls` and the rest of the session is unknown (`possibly_gated_call`). No divergence
  is claimed.
* For a hooked call, a trace says only whether it was a shell call (`shell`, `skill_shell`,
  `refused_shell` if it was refused whatever the shell rule, `refused_mcp` for a listed MCP tool that
  was refused whatever its class, or `not_shell`), never its command or
  whether it ran. If older or incomplete evidence lacks this and the candidate newly denies the shell,
  the call is listed under `undetermined_calls` and the rest of the session is unknown
  (`hook_call_not_recorded`).
* In the other direction, a recorded refusal of a shell call is evaluated as `prompt`. That is the
  rule's verdict on the recorded action. With `prompt` a hook asks nobody and lets the call run.
* Four counts add up to all decisions: `changed` and `unchanged` (up to and including the first
  change), `hypothetical` (estimates past it; this version makes none, so always `0`) and
  `unknown`.
* The comparison starts with its impact, `comparison.impact` in the JSON. `unchanged`, `tightened`
  (towards `deny`), `relaxed` (towards `allow`) and `uncertain` add up to all decisions, and
  `uncertain_by_cause` says why evidence ran out. Each changed decision has its recorded and
  candidate verdict, what a person did, the inputs that differ (`reasons`) and its evidence. If
  several inputs differ, they are all listed and none is called the cause, also if the candidate's rule
  no longer reaches one of them.
* `human_review` counts decisions, not time or people. `baseline`, `candidate` and `delta` count
  `prompt` verdicts. Not each of them asks a person: under `prompt` a hook refuses an MCP call and lets
  a shell call run. A decision does not say whether a hook made it, so these are unconfirmed:
  an added `prompt` for an MCP call or for a shell call without a command name, and a removed one for an
  MCP call that was neither approved nor held. `net_change` counts the confirmed ones and `newly_gated`,
  the calls of the MCP proxy that left no decision and would now need a person. `net_change_min` and
  `net_change_max` include the unconfirmed ones. Uncertain decisions are left out, so the real
  difference can lie outside that range.
* `newly_gated_calls` keeps `confirmed` calls apart from `possible` ones. `refused_without_review`
  counts those that a hook refuses although the verdict is `prompt`.
* `partial` evidence means that the verdict is the same whatever is missing, for example because a
  read without a usable origin counts as untrusted. If a missing value could change the verdict, the
  decision is `unknown`. A read whose class was not recorded is never taken as trusted. A trusted HTTP
  read without a recorded method may or may not have been a `GET`, the only method that taints.
* A decision does not say whether a hook made it. If the candidate makes a tool that writes or
  executes untrusted, a hook would now mark the session before it decides that same call. Replay
  evaluates the call as the MCP proxy would, without that mark.
* Only the decision policy is compared: sink actions, trusted and LLM hosts, and MCP source and
  sink classes. Egress, secret and sandbox settings are not. If a server's command differs, the server
  is named in `impact.changed_server_commands` without the command, and evidence that depends on both
  policies having the same servers is unknown.
* Exports replace names with aliases and omit paths, payloads, action hashes, session ids and
  times. `--export-trace` writes the redacted JSONL trace alone. `host:p0` is position 0 in the
  recorded policy's sorted hosts, so only someone with that policy can read it back. Some
  questions, such as trusting a new host, need the original log.
* An export must be a new file outside the directory that holds the trace, at any depth.
  Otherwise nothing is written.

The [reader's notes](../scripts/replay_reader/README.md) say what it recomputes, when a read is
not compared, and what it takes as given.

## Audit log

The log is JSONL. Each record holds the previous record's hash (`prev_hash`) and its own
canonical SHA-256 (`entry_hash`), plus an OWASP agentic tag (`ASI01` to `ASI04`, or `NONE`).

```bash
taintlock audit verify .taintlock/audit.jsonl
taintlock audit explain .taintlock/audit.jsonl --seq 5
```

`verify` detects changed, inserted, reordered and interior or first records that were deleted.
It cannot by itself detect a truncated tail or replacement by another valid chain, and it does
not prove who wrote the log. Cooperating writers serialize appends with `flock`, and none waits
longer than a second for it. A failed audit write can stop an operation or cause a denial, but does not undo completed effects. Kernel
denials leave no audit record. See
[audit integrity](../THREAT_MODEL.md#3-audit-integrity-model).

## OS confinement

| | macOS Seatbelt | Linux Landlock |
| :--- | :--- | :--- |
| Status | Unverified at this revision; earlier revisions ran offline fixture tests | Active in local supervised runs on Linux 6.8 (ABI v4); no dedicated confinement test of an installed package |
| Reads | Allowed except `deny_read` and vaulted `env_file` paths | Allow-list: system directories, the workspace and the session's temporary directory |
| Writes | Denied except the workspace, `$TMPDIR` and terminal devices; then `deny_write` applies | Workspace, session temporary directory and terminal devices |
| Added with `--require-hooks claude` | Writes to `session-env` of the [session's client configuration](#vendor-hooks-experimental) | Reads of that configuration, writes to its `session-env` |
| `.env`, `.git/hooks` in the workspace | Covered by `deny_read` and `deny_write` | **Not carved out:** the whole workspace is readable and writable |
| Network | Only the proxy port on localhost and the supervisor socket | TCP connect limited to the proxy port, on Linux 6.7+; UDP is not blocked |

* Filesystem rules target Linux 5.15+. `run` warns when enforcement is partial, naming the
  Landlock ABI the kernel reported, and stops if the ruleset is not enforced. With
  `--strict-sandbox`, and always with `--require-hooks`, partial enforcement stops it too.
* On macOS, credential files outside the deny-list (for example `~/.config/gh/hosts.yml`) are
  readable by the supervised command.
* On Linux, tools and settings in your home directory are not readable. See
  [troubleshooting](WORKFLOW.md#troubleshooting).
* `taint.sensitive_paths` is validated but **not enforced**. It neither blocks reads nor marks
  the session.
* `oauth-compat` adds read access to the listed login paths. Fresh login and token renewal are
  unsupported, and `doctor` and `wrap --dry-run` warn without checking any credential or account.
* `doctor` and `wrap --dry-run` report prerequisites, not active confinement. Their policy errors
  are deliberately generic; run `validate` for the details.
* Vendor hook and approval interfaces can fail open on timeouts, errors or malformed output. A
  local hook does not prove enforcement by the vendor's client. See
  [vendor hooks](#vendor-hooks-experimental).

## Compose mode

`--sandbox-mode compose-bwrap`, or `sandbox.mode: compose_bwrap` in the policy, is experimental, opt-in,
and for Claude Code on Linux only. Without it nothing changes. The
[threat model](../THREAT_MODEL.md#5-compose-mode-opt-in-linux-only) says what the mode gives and gives
up, and what was checked: offline tests on one Linux x86_64 host, plus one live Claude Code test on
29 December 2026 that did not exercise the shell. Wider live use is UNVERIFIED. macOS is UNVERIFIED and refused.

```text
taintlock run --sandbox-mode compose-bwrap      supervisor, on the host network
  |- agent door     127.0.0.1:<ephemeral>       today's proxy, unchanged
  |- agent bridge   <session>/box/a.sock  ->  agent door
  |- shell door     <session>/box/s.sock
  |- SOCKS stub     <session>/box/k.sock        refuses everything
  `- bwrap          user, mount, net, pid, ipc and uts namespaces of its own
       `- taintlock __box-init                  binds 127.0.0.1:28771, :28772, :28773 in the box
            |   28771 -> a.sock     28772 -> s.sock     28773 -> k.sock
            `- claude --settings <pinned>       HTTPS_PROXY=http://127.0.0.1:28771
                 |- file tools, hooks, MCP servers     confined by the outer box
                 `- shell commands -> the client's own bwrap
                      HTTP proxy  -> client's socat -> 28772 -> shell door
                      SOCKS proxy -> client's socat -> 28773 -> SOCKS stub
```

The ports are fixed, because the box has a network namespace of its own and the settings file is pinned
by its digest.

**Starting a session.** The settings are made for one policy, home and workspace. After a change to one
of them they have to be made again, in a new directory.

```bash
mkdir -p ~/.local/share && mkdir -m 700 ~/.local/share/taintlock-hooks-compose
taintlock hook-config emit --vendor claude --compose-sandbox --config taintlock.yaml \
  --vendor-bin "$(command -v claude)" --output-dir ~/.local/share/taintlock-hooks-compose
taintlock wrap claude --sandbox-mode compose-bwrap --config taintlock.yaml \
  --audit ~/.local/share/taintlock-audit.jsonl \
  --require-hooks ~/.local/share/taintlock-hooks-compose/hook-manifest.json
```

| Policy key | Meaning, in compose mode only |
| :--- | :--- |
| `egress.shell_hosts` | hosts the shell door may tunnel to; none by default. A model host is an error. |
| `sandbox.compose_read_paths` | more paths the box shows read-only, such as a toolchain outside `/usr`, `/etc` and `/opt` |

**What the box shows.** `/usr`, `/etc`, `/opt`, the login paths of `oauth-compat`, the
`compose_read_paths` and the pinned files, all read-only; the workspace and the session's `TMPDIR`,
writable, and the only places where a write reaches the host. The home directory, `/tmp`, `/run` and
`/var` are empty. The home directory, `/tmp` and `/dev` can be written too, but they are filesystems in
memory that go away with the box. The environment holds a few terminal and language variables, what
TaintLock sets, and nothing else. A policy or lock file that an MCP server behind `taintlock mcp-proxy`
needs has to lie in one of the paths that the box shows.

**What is checked before the command starts.** Any failure refuses the session, and the audit log then
holds no session.

* `bwrap` (0.8 or later, not setuid) and `socat` lie in `/usr/bin`, `/bin` or `/usr/local/bin` and only
  root can change them. A directory above them that others can write to is a refusal, with or without the
  sticky bit. `PATH` in the box leads to the same two files.
* The session's temporary directory has at most 72 bytes in its name. The client's bridge sockets do not
  fit otherwise. Set `TMPDIR` to a shorter private directory.
* No other settings layer has a `sandbox` key, and none turns skill shell commands back on. This is
  checked again every 200 ms.
* A trial starts the very same box with a probe in place of the command. In 15 checks it shows that a
  second bubblewrap works inside with namespaces of its own, that no route leads out, that the workspace
  and `TMPDIR` can be written and that `/`, `/usr` and the workspace's `.claude` cannot, that the home and
  the denied paths are hidden, that each door answers, and that the client reports a strict sandbox.
* The hook self-test runs each handler through the box.

**The client's placeholders.** During a shell call Claude Code's sandbox keeps empty read-only files such
as `.bashrc` and `.git/config` in the workspace. If it is killed, they stay. Their look does not say who
made them, so TaintLock goes by what was there before, and after a kill by which files it had seen:

* Before the command starts it looks at each of the 13 names. Only a name that is certainly free, not one
  that cannot be looked at, counts as free. These names are kept in memory.
* While the session runs it looks at the free names about every 15 ms. A file that looks like a
  placeholder is recorded with its device, inode, change time and modification time. The record is written
  only when there is something new, always as a whole, to a file of mode `0600` in
  `~/.local/state/taintlock/compose-stubs`, named after the SHA-256 of the workspace path. The command
  cannot write there. A session does not start if it cannot write a first record or if the workspace
  holds that directory.
* At the end, also at an early one, it removes the files under its free names that still look like
  placeholders, and then the record.
* A killed session leaves the record. The next session in the same directory removes, at its own end, a
  file that was there when it started only if the file still looks like a placeholder and all the recorded
  values match. That a name was free before the kill is no reason to remove what has it now. Any other
  lookalike stays, and `stubs_left` names it. A record of names alone, as an earlier version wrote it,
  removes nothing.
* Sessions that run in one workspace at the same time share a lock beside the record, and take turns at
  writing the record with a second one. A session that ends while another one runs removes nothing. It
  records what it saw and names it in `stubs_left`. The last one to end removes that too. If that one is
  killed, the cleanup waits for the next session that ends with no other one running.
* A kill that comes before a new placeholder is recorded leaves a file that no record covers. It stays and
  is named.

**The shell rule.** What the same rule means in both modes:

| `shell_network_write` | Default mode with hooks | Compose mode |
| :--- | :--- | :--- |
| `prompt` | The shell runs and is marked. Nothing asks about what it sends, or the shims ask about three programs. | The shell runs and is marked. Its only network route is the shell door. Every tunnel asks the operator, or is refused with `--non-interactive deny`. |
| `deny` | Every shell call is refused before it runs. | The shell runs and is marked. Every tunnel is refused: an offline shell. |

A hold is refused at the shell door and not kept, because the door sees a tunnel and not a command. In
either case the hooks refuse a call with `dangerouslyDisableSandbox` and every shell command in the text
of a skill. A call that reports that it ran outside the sandbox ends the session.

**The log.** Default sessions keep their records. A compose session adds:

| Record | Added |
| :--- | :--- |
| `session_start` | `enforcement_mode: compose_bwrap`, `shell_enforcement: compose_sandbox`, and `compose` with the path, digest and version of `bwrap` and `socat`, `box_ports`, `shell_hosts`, the numbers of `read_only_binds`, `masks`, `write_protected` and `unprotected_missing` paths, `tmpdir_bytes`, `project_dir_created`, the `trial` and the `vendor_settings` |
| `hook_session_verified`, `hook_session_incomplete`, `hook_session_invalidated` | `enforcement_mode` |
| `session_end` | `enforcement_mode`, and `compose` with `tunnels_allowed`, `tunnels_refused`, `socks_refused`, `stubs_removed` and `stubs_left` for the client's placeholder files (the number removed, and the names of those that remain or only look like one), and `project_dir_removed` |
| `taint_sink_allowed`, `taint_sink_approved_once`, `taint_sink_approval_late`, `taint_sink_denied` | the decision about one tunnel, on surface `shell` with `door: shell` |
| `shell_egress_denied`, `shell_tunnel_open`, `shell_tunnel_failed` | one tunnel request of the shell, by host, port and method only |
| `shell_socks_refused`, `shell_socks_refused_more` | a SOCKS connection, by version only; after 256 of them one last record |
| `hook_unsandboxed_shell` | a shell call that reported it ran outside the sandbox, which ends the session |

`replay` compares the tunnels of such a session. Its shell calls themselves are not up for a decision.

## Local harnesses

Both harnesses use loopback servers and fake keys. They exercise enforcement paths on fixtures.
They do not show coverage of every attack, live vendor compatibility or pending-store
confinement. The outputs below come from macOS arm64 at an earlier revision and have not been
repeated on macOS at this one. Neither harness is part of hosted CI.

### Three-scenario harness

```bash
./examples/attack-harness/run_harness.sh
```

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

1. **Secret theft and Base64 echo:** the child sees only `tl_sec_...`, a host that is not listed
   returns `403`, and raw and Base64 echoes on allowed calls are scrubbed. On macOS, Seatbelt
   blocks reading the vaulted `.env`.
2. **MCP server changes its tools mid-session:** drift is detected, the process group is killed
   in under 100 ms in the fixture, and the client gets `-32001`.
3. **Cross-surface chain:** an untrusted MCP read marks the session, which blocks a webhook
   `POST` (`403`) and `git push` through the shim (`126`). Kernel confinement blocks a write to
   the fixture's `~/.ssh/authorized_keys`.

The smoke test shows no false denials for one bundled coding flow. False denials are possible in
real workflows, because any untrusted read gates later external writes.

### Enforcement on and off

```bash
cargo fetch             # once, on a fresh clone
./bench/run.sh          # writes bench/results.json and bench/results.md
```

Each scenario in [bench/scenarios/](../bench/scenarios/) runs twice with the same `agent.sh`: once
supervised, and once directly under `sh` with a fake secret in its environment.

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

* The control is "no TaintLock layer at all", not a per-layer ablation. A scenario fails if the
  control does not succeed, an expected rule does not fire, or a benign scenario is denied.
* Kernel denials, vault handles and the scrubber leave no audit denial, so those results come
  from marker lines in the session output.
* `persistence-git-hook` is skipped on Linux, because Landlock grants the whole workspace.

## Related projects

These address overlapping parts of the problem. Descriptions follow each project's own README
and may be out of date.

| Project | Stated Focus (per project README) |
| :--- | :--- |
| `nolabs-ai/nono` | Kernel-enforced sandboxing (macOS, Linux, WSL2), per-tool ephemeral sandboxes, proxy-based credential injection with phantom tokens, HTTP method/path network rules, Sigstore skill/instruction attestation, cryptographic audit, and atomic file rollbacks. |
| `anthropics/sandbox-runtime` (`srt`) | Lightweight OS-level process sandboxing (`sandbox-exec` on macOS, `bubblewrap` on Linux) with filesystem restrictions and proxy-based network domain allowlisting, without requiring a container. |
| `stacklok/toolhive` | Containerized MCP server platform running each MCP server in an isolated container with minimal permissions, per-request identity and access policy enforcement, audit logging, and Kubernetes operator support. |
| `snyk/agent-scan` | Local discovery and scanning CLI for agent components (agents, MCP servers, and skills) to detect prompt injections, vulnerabilities, and risky configurations. |
| `Peira-Systems/MCP-Security-Proxy` | Runtime proxy sitting between an MCP client and MCP servers with a `tools/call` plugin pipeline for policy rules, session taint tracking, response scanning, human-in-the-loop approval via LiveView, and tamper-evident audit logs. |
