# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Version labels are
explained in [docs/VERSIONING.md](docs/VERSIONING.md).

## [Unreleased]

Not part of the published v0.1.0 binaries. Builds from `main` still report `0.1.0`; see
[docs/VERSIONING.md](docs/VERSIONING.md#first-public-release).

### Changed

* `taintlock mcp-proxy` started outside `taintlock run` (with no supervisor IPC attached) now
  fails closed for MCP tools classified as `external_write` or `exec`: it refuses those calls with
  JSON-RPC error `-32002` and a message directing the user to start the client under
  `taintlock run`, and records `mcp_sink_denied`. Previously, unsupervised `mcp-proxy` runs let
  `external_write` and `exec` tools through without gating. Schema pinning (`tools/list`) and
  read-only tools (`sink: none`, `sink: local_read`) still run standalone.
* `taintlock mcp-wrap` now prints a note reminding users to start their MCP client under
  `taintlock run` for taint tracking and write gating, and that `external_write` and `exec` tools
  are refused outside `taintlock run`.

### Added

* `taintlock demo --same-tool`: an offline comparison in which one MCP tool returns the same text
  from a trusted origin, from an untrusted origin and with no origin reported. The policy and the
  proposed command are the same in every session. `--retain` keeps a redacted, read-only snapshot of
  the held session. Plain `taintlock demo` is unchanged.
* `taintlock mcp-proxy --allow-unsupervised-no-protection`: explicit opt-out for running
  `external_write` and `exec` MCP tools without a supervisor session (no write protection). Prints
  a startup warning to standard error and records `mcp_unsupervised_no_protection` in the audit
  log.
* The terminal prompt for a gated MCP write shows the arguments of the call. Vaulted and
  secret-shaped values are masked, control characters are escaped, and long values are shortened
  with a note and can be shown in full.

### Fixed

* If the MCP client disconnects or cancels a call while its approval prompt is open, the proxy drops
  the call. A later answer neither forwards it nor clears taint.
* The `README.md` in a preview bundle links to GitHub instead of to files that the bundle does not
  contain.

### Documentation

* The README has a shorter compatibility table, says how `main` differs from v0.1.0, and covers the
  fail-closed MCP proxy and its limits.
* Recorded one live test of `--require-hooks codex` (Codex CLI 0.179.0 with `gpt-6.2-sol`, Linux, mock
  tracker, no injected instructions). See the README for its limits.
* The roadmap, workflow, versioning and package pages no longer say that nothing is published.
* Hosted CI runs 16 of the 22 integration targets on Linux and macOS, up from 4 and 6.
  [docs/TESTING.md](docs/TESTING.md) lists them, and why the others are left out.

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
