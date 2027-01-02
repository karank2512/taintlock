# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Version labels are
explained in [docs/VERSIONING.md](docs/VERSIONING.md).

## [Unreleased]

### Added

* `taintlock review` shows an `ATTENTION` block below the status line, and an `attention` list in the
  JSON of the list, item and session views. It names what the approval status does not cover: older
  items that still wait, invalid or incomplete hook evidence, refusals behind closed gates, stopped MCP
  servers, MCP calls refused while the proxy had no usable evaluation record, and MCP proxies without
  protection.
  [docs/WORKFLOW.md](docs/WORKFLOW.md#6-review) lists the codes and what the block cannot show. Handoffs
  and snapshots do not contain it.
* In the review JSON, each decision has a `category`, and each session has `hook_evidence`,
  `unprotected_mcp_starts` and its own `attention`. `review_schema_version` stays `1`.
* The review prints why an action was refused (`Why`) when no policy rule explains it.
* **Vault mode (experimental):** `taintlock run --vault` and `wrap --vault` give the command a random session
  token (`tlk_phantom_...`) in place of each captured credential. The real value is written only into an
  HTTPS request that matches a binding of that name, after the taint policy has allowed its use, for reads
  too. Credentials can come from your shell (`--vault-env`, and common provider names by default), from a
  dotenv file (`--vault-env-file`) or from the policy. `--vault-plan` shows names and bindings without
  starting anything. GitHub tokens are read-only on the API unless you add a scope with `--vault-preset`. The
  start is refused when the command could read another copy of the value, and for keychain sources outside
  compose mode, unless you accept that by name.
  [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#vault-mode-experimental) says what it covers and what it does not.
* Policy: an optional `vault:` block, the secret source `type: env` (vault mode only), and `scheme`,
  `basic_username` and `port` in `inject` rules.
* An example policy: [vault-github.yaml](examples/policies/vault-github.yaml).

### Security

These apply to every session, with or without `--vault`:

* **MCP messages are redacted under `taintlock run`.** The proxy that the command line starts did not redact
  vaulted secrets in server messages, and `tools/list` replies were passed on without redaction in every case.
  Now the supervisor searches each message when the session has vaulted secrets, including `tools/list` replies
  and the server's text in pin and rug-pull errors. Pins are still checked on the original. A message that
  cannot be searched is withheld (`mcp_response_withheld`).
* **Redaction finds more forms:** hexadecimal, and Base64 of a value that stands in the middle of a longer
  text.
* **Audit details are redacted** before a record is hashed and written. Keys, hashes and references are left
  as they are.
* **One name for the server.** On intercepted hosts the TLS server name, the request target and the `Host`
  header must agree with the `CONNECT` host, or the request gets `421` (`authority_mismatch_denied`). The proxy
  writes the `Host` header itself.
* **Malformed request heads get `400`** (`malformed_request_denied`): folded lines, control bytes, spaces
  before the colon, repeated or conflicting `Content-Length`, and `Content-Length` with `Transfer-Encoding`.
* **Encoded replies are refused** with `502` (`compressed_response_refused`) from a host that has a binding
  for a vaulted secret. TaintLock asks for plain replies and cannot search others.

### Changed

* The local denial summary of `taintlock review` gives every refusal exactly one cause, so the parts add
  up to the total. The hook verdict of a session is no longer counted, MCP server stops have their own
  sentence, and hook records of a call that may already have run are not described as prevented actions.
  The text for refusals that a policy rule explains is unchanged. **This is local only:** the summary,
  the counts and the decision rows of `--handoff` stay as they were.
* The review and the handoff name three more ways in which a session ended: invalidated hook evidence,
  incomplete hook evidence and a supervisor error. All three read `ended without an exit code` before.
  A handoff close to its limit of 1 MiB keeps the old text if the new one would not fit.
* Hosted CI also runs the new `review_attention` and `vault_phantom` targets: 18 of 25 integration targets.

### Fixed

* `taintlock review` counted a refusal behind closed gates as "refused outright by a deny rule",
  although no policy rule decided it.
* The local denial and approval counts of `taintlock review` cover the whole session. They stopped at the
  256 decisions that are listed for it.
* The local review pairs the two records of one refused MCP call by server, tool and action, each at most
  once. It no longer hides a refusal for which the proxy had no usable evaluation record, and other
  records in between no longer make one call count twice.

## [0.1.2] - 2027-01-02

Unsigned, experimental prerelease.

### Security hardening

TaintLock v0.1.2 hardens MCP response validation, request correlation, resource-origin handling, and
8 MiB input buffering (found in internal review, no known exploitation; upgrade recommended).

**Breaking policy check:** 22 percent-escaped resource-origin spellings are now rejected on policy load;
review resource-origin policy compatibility.

* **Resource origins.** Each character has one accepted spelling. These 22 must be written plainly, and
  their percent-escaped form is no longer accepted: ``! " $ & ' ( ) + , : ; < = > @ [ ] ^ ` { | }``. For
  example, write `:` instead of `%3A`. A policy with such an escape in the `origin` of a rule does not
  load. A read whose reported origin has one is untrusted, with `origin_status` `invalid`.
* **Tool content.** When a resource rule covers a tool, the `content` of its result must be absent or a
  list of objects. With any other shape the read is untrusted, with `origin_status` `invalid`.
* **Response validation.** Lines from an MCP server with only whitespace are ignored. Each other line must
  be valid UTF-8 and a single JSON object without repeated member names, with the shape of a JSON-RPC
  request, notification or response. If a line within the 8 MiB limit fails this check, for example a
  JSON-RPC batch, the session ends and `mcp_malformed_message_killed` is recorded. The check covers the
  shape of a message, not full conformance to JSON-RPC 2.0.
* **Request correlation.** Responses are matched to requests by the value of the id, so `7` and `7.0` are
  the same id and a string never matches a number. A response that matches no request in flight is dropped
  and recorded as `mcp_unsolicited_response_dropped`. An error with a null id is still forwarded.
* **Repeated members from a client.** The proxy still decides on the last value. The server now receives
  the message as the proxy read it, not the original line.
* **Input buffering.** The 8 MiB limit on a line is enforced while the line is read, not after it. The
  limit itself has not changed.

### Added

* A [benchmark harness](research/perf-bench/README.md) for the runtime overhead of `taintlock run`. It has
  no timing results yet. Development tool only, not in the binary. (#37)
* An [example](examples/poisoned-issue-ollama/README.md) with a poisoned issue, a local Ollama model, a
  fake key and a simulated webhook, plus an offline mode with a scripted model. (#40)
* A first [research result](docs/RESEARCH.md#results) on how much of a fixture trace `taintlock replay` can
  compare, with its [script and data](research/README.md). Not in the binary. (#39)

### Changed

* The README starts with a definition, a short story and a one-command install. The full experimental
  scope moved lower on the page with the same content. (#40)
* The README has a demo video, and records one live test of `agy` through the MCP proxy. See the README
  for its limits. (#41, #43)

## [0.1.1] - 2026-12-31

Unsigned, experimental prerelease. **Upgrade if you run `taintlock mcp-proxy` or use `mcp-wrap`.** In
v0.1.0, an MCP proxy started outside `taintlock run` lets external writes through.

### Security

* `taintlock mcp-proxy` started outside `taintlock run` (with no supervisor IPC attached) now fails
  closed for MCP tools classified as `external_write` or `exec`. It refuses those calls with JSON-RPC
  error `-32002` and a message directing the user to start the client under `taintlock run`, and
  records `mcp_sink_denied`. v0.1.0 let these calls through without gating. Schema pinning
  (`tools/list`) and read-only tools (`sink: none`, `sink: local_read`) still run standalone. (#30)

### Added

* The terminal prompt for a gated MCP write shows the arguments of the call. Vaulted and
  secret-shaped values are masked, control characters are escaped, and long values are shortened
  with a note and can be shown in full. (#29)
* `taintlock mcp-proxy --allow-unsupervised-no-protection`: explicit opt-out of the refusal above, with
  no write protection. It prints a startup warning to standard error and records
  `mcp_unsupervised_no_protection` in the audit log. (#30)
* `taintlock demo --same-tool`: an offline comparison in which one MCP tool returns the same text
  from a trusted origin, from an untrusted origin and with no origin reported. The policy and the
  proposed command are the same in every session. `--retain` keeps a redacted, read-only snapshot of
  the held session. Plain `taintlock demo` is unchanged. (#33)
* A `taintlock replay` comparison starts with the impact of the candidate policy: how many decisions are
  unchanged, tightened, relaxed or uncertain, and the net change in verdicts that need a person, as a
  range where the trace does not settle it. Each changed decision lists the inputs that differ and
  whether its evidence is complete. The JSON has this as `comparison.impact`. (#34)

### Changed

* `taintlock replay` no longer takes a read without a recorded class as trusted, and no longer claims a
  divergence at a call that only may be gated. Decisions that depend on either are now unknown, so a
  comparison can report more unknown decisions than v0.1.0 did for the same trace. (#34)
* The Python [replay reader](scripts/replay_reader/README.md) recomputes the impact and compares every
  field of a decision or read. It still accepts exports of 0.1.0, with a note where their results may be
  too certain. The reader that came with v0.1.0 refuses new exports. (#34)
* `taintlock mcp-wrap` prints a note reminding users to start their MCP client under `taintlock run`
  for taint tracking and write gating, and that `external_write` and `exec` tools are refused outside
  it. (#30)
* Hosted CI runs 16 of the 23 integration targets on Linux and macOS, up from 4 and 6.
  [docs/TESTING.md](docs/TESTING.md) lists them, and why the others are left out. (#32)

### Fixed

* If the MCP client disconnects or cancels a call while its approval prompt is open, the proxy drops
  the call. A later answer neither forwards it nor clears taint. (#29)
* The `README.md` in a preview bundle links to GitHub instead of to files that the bundle does not
  contain. (#32)
* The benchmark harness no longer copies bytes quadratically when it reads a descriptor. Development
  tool only, not in the binary. (#31)

### Documentation

* The README has a shorter compatibility table, says how v0.1.0 differs from this version, and covers
  the fail-closed MCP proxy and its limits. (#28, #30, #32)
* Recorded one live test of `--require-hooks codex` (Codex CLI 0.179.0 with `gpt-6.2-sol`, Linux, mock
  tracker, no injected instructions). See the README for its limits. (#27)
* The roadmap, workflow, versioning and package pages no longer say that nothing is published. (#27, #32)

## [0.1.0] - 2026-12-29

First release, an [unsigned, experimental prerelease](https://github.com/karank2512/taintlock/releases/tag/v0.1.0).

### Added

* `taintlock demo`: an offline comparison of trusted and untrusted sources with a scripted client
  and a local mock receiver. `--retain` keeps a redacted, read-only snapshot.
* `taintlock review`: a read-only account of what changed, what needs a decision, what happened
  after approval and which evidence is missing, with a redacted `--handoff`.
* `taintlock replay` (experimental): checks whether a recorded policy reproduces its verdicts and
  shows which ones another policy would change, with redacted exports, fictional fixtures and a
  separate Python reader.
* Source tracking for reads through the MCP proxy, HTTP proxy and opt-in `taintlock read-file`,
  including MCP `resource_rules` that classify by reported origin.
* `taintlock run`: supervision with secret handles, a TLS egress proxy, session taint tracking,
  optional `git`, `gh` and `ssh` shims, output scrubbing, and Seatbelt or Landlock confinement.
* `run --require-hooks`, `hook-config` and `hook-adapter` (experimental): vendor hooks for Claude
  Code and Codex that mark a session before a built-in tool runs and fail closed. Tested with
  synthetic events, and offline with one build of each client and a scripted model. Only the vendor
  binary pinned with `hook-config emit --vendor-bin` starts, unless `--hook-arbitrary-command` is
  given. A session with a tool call that never completed is recorded as `hook_session_incomplete`
  and fails.
* `shell_network_write: deny` refuses every shell call and every skill shell command that Claude Code
  reports through its hooks, before it runs. `hook-config emit --deny-shell` also turns skill
  commands off in the client. Checked offline with one build and a scripted model.
* Hook events `PostToolUseFailure` and `PreSkillShellCommand` of Claude Code.
* `--sandbox-mode compose-bwrap` (experimental, opt-in, Linux and Claude Code only): the agent runs in a
  bubblewrap box and its shell in the client's own sandbox inside it, with one network route that
  TaintLock decides about. Under `shell_network_write: deny` the agent keeps an offline shell. New policy
  keys `sandbox.mode`, `sandbox.compose_read_paths` and `egress.shell_hosts`, and
  `hook-config emit --compose-sandbox`. Defaults do not change. Tested offline on one Linux x86_64 host;
  macOS is UNVERIFIED. One live model session was run on Linux (see the release notes). The threat model says what the mode gives and gives up.
* `run --strict-sandbox`: refuse to start when Landlock enforcement is partial.
* `--non-interactive hold` and `taintlock pending`: a **simulated** workflow for holding shell
  commands. Approval never runs the command.
* `taintlock mcp-proxy` and `mcp-wrap`: tool schema pinning for MCP `stdio` servers.
* `init`, `validate`, `doctor`, `check-repo`, `audit verify`, `audit explain` and
  `wrap --dry-run`.
* Unsigned Linux x86_64 preview packaging with user-local install and uninstall scripts and a
  clean-install check. The same scripts build and check a macOS arm64 bundle, checked on one Mac
  (macOS 27.2.1).
* A root `install.sh` that checks a release's SHA-256, installs it for one user and runs the demo.
  Before this release it was tested only against a local server.
* Example policies, a workflow guide, architecture, research and roadmap pages, a contributing
  guide and issue templates.

### Changed

* A policy with `shell_network_write: deny` starts only with verified hooks of a pinned Claude Code
  binary. Before, `run` accepted it with shims, which cover `git`, `gh` and `ssh` found through
  `PATH`, or with nothing at all. `prompt`, the default, works as before.
* `session_start` records the shell rule, how the command was launched and what enforces the rule.
* Hook configurations for Claude Code register two more events. Generate them again.
* The README is shorter and puts platform support and limits before the reference material.
  Internals moved to [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
* A failed audit write through the supervisor socket or the HTTP proxy now closes every gate of the
  session at once. Before, only the affected request was refused.
* When a session ends, the supervisor socket lets accepted requests finish for up to 2 seconds and
  writes nothing afterwards.

### Fixed

* On macOS, sessions with `--require-hooks` did not start under the default `TMPDIR`. Its path, with links
  resolved, has 56 bytes, and the self-test's socket below it had 107, where macOS accepts 103. The session
  directory is now named `tl-<16 hex digits>` and its sockets `ipc.sock` and `try.sock`, so a `TMPDIR` of
  70 bytes still fits. The self-test also reaches its socket through `TMPDIR` as given, like the session
  does. Checked on Linux with paths of that length, and on macOS 27.2.1 under its default `TMPDIR`.
* `--require-hooks claude` works with the installed client in the default mode. Claude Code 2.1.353
  could not make its `session-env` directory, ran no hook, and every session ended before the first
  model request. If `CLAUDE_CONFIG_DIR` is unset or empty, such a session now gets its own
  configuration directory, of which only `session-env` can be written. Settings, memory and
  transcripts of `~/.claude` are not used in it. It is refused if `TMPDIR` lies in the workspace, the
  home directory, a system directory such as `/run`, or a path of `allow_oauth_paths`. Compose mode,
  other sessions and a directory that the caller chose are unchanged.
  Tested offline on Linux with a scripted model; macOS is UNVERIFIED.
* An approval that a person gives after the caller has gone, such as a shim that timed out, no longer
  clears taint or counts as an approval. It is recorded as `taint_sink_approval_late`. If the caller
  leaves just before the answer is written, `taint_sink_approval_undelivered` follows the approval and
  cleared labels are raised again, with a record for every source. The shell door of compose mode also
  takes a client as gone if its sending side has ended before the tunnel is open, because it sees only
  that of a client behind the forwarder. The supervisor socket still answers a caller that ended just
  its sending side. A caller that leaves with the answer already in its socket buffer is not noticed.
* `taintlock replay` stops a comparison at the first shell call or skill command that a hook reported
  and only the candidate denies. Before, a change from `shell_network_write: prompt` to `deny` could
  show later decisions as unchanged. Exports say of each hooked call whether it was a shell call, and
  what follows a call in evidence without that is unknown.
* `taintlock review` could print ten trusted reads and leave the untrusted source of a hold in the
  JSON output. Audited item and session views list every distinct untrusted source first (subject
  to the 512-character display cap), `--list` names up to three and counts the rest, and trusted
  reads are shown as a count. Redacted handoffs fold repeated source rows, drop listed trusted
  rows, omit per-decision source links, or cap excess source rows (retaining distinct untrusted
  sources first) with a missing-evidence note if needed to stay within the 1 MiB snapshot limit.
* `pending show`, pending-only review and the approval prompt name the latest untrusted source when
  a later sensitive read was also recorded, and pending-only review keeps untrusted and sensitive
  source identities separate (reporting unattributed session labels when a record does not name
  them).

### Known limitations

* Live model testing covers one Claude Code session pair on Linux in compose mode. Other clients and modes are unverified.
* `oauth-compat` does not support fresh login or token renewal.
* macOS arm64 has been checked on one machine. Windows is not supported.
* `taint.sensitive_paths` is accepted but not enforced.
* Write confinement of the pending store and mock sink is unverified.
* On Linux, files inside the workspace, including `.env`, are not protected by `deny_read` or
  `deny_write`.
