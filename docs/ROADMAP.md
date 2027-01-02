# Roadmap

There are no dates here. An item moves up only when there is evidence for it. TaintLock is in
`0.1.x` development. The first release,
[v0.1.0](https://github.com/karank2512/taintlock/releases/tag/v0.1.0), is an unsigned, experimental
prerelease for Linux x86_64 and macOS arm64, published on 29 December 2026. The latest,
[v0.1.1](https://github.com/karank2512/taintlock/releases/tag/v0.1.1), was published on 31 December
2026 and fixes unguarded writes in `mcp-proxy`. The source is at `0.1.2`, which hardens how `mcp-proxy`
handles server messages: see the [changelog](../CHANGELOG.md).

## Works locally today

Checked on Linux x86_64 (Ubuntu 24.04, Linux 6.8). What was checked on macOS arm64 is in the
[compatibility tables](../README.md#supported-platforms-and-clients).

| Capability | How to check it |
| :--- | :--- |
| Install the published release | The [quickstart](../README.md#install-the-preview-binary) |
| Source changes the decision | `taintlock demo` |
| Supervised `git push`, allowed or held | [WORKFLOW.md](WORKFLOW.md) |
| Read-only review and redacted handoff | `taintlock review` |
| Strict policy validation | `taintlock validate` on [examples/policies/](../examples/policies/) |
| Audit hash chain | `taintlock audit verify` |
| Unsigned preview bundle, install and uninstall | [scripts/preview_package/](../scripts/preview_package/README.md) |

## Experimental or in progress

* **Decision replay.** The export format may change. It compares decision policy only.
* **Pending workflow.** Simulated: approving never performs the action. Shell commands only.
* **`resource_rules`.** They need an MCP server that reports origins.
* **Vendor hooks.** Tested with synthetic events, and offline with one build of each client and a
  scripted model. Claude Code was given its hooks with `--settings`. Offline, only the Codex adapter
  was tested, with hooks in a user file trusted by hash. `--require-hooks codex` with a root-managed
  `/etc/codex/requirements.toml` was tried once with the real client and a live model, for tracker
  tool calls only. Still open: shell calls, file edits and injected instructions on Codex.
  Hooks mark reads. Gating `git`, `gh` and `ssh` needs `--enable-shims` or an MCP sink.
* **Denying the shell.** `shell_network_write: deny` refuses every shell call and skill command that
  Claude Code reports. Still open: a live session with shell calls, skills that ship with the client, and Codex shell calls.
* **A shell under a strict rule.** An opt-in [compose mode](ARCHITECTURE.md#compose-mode) for Linux
  lets the agent keep an offline shell under `shell_network_write: deny`. It is experimental and was
  tested offline on one Linux x86_64 host, and once with a live model. Still open: wider live testing, and macOS, which
  is UNVERIFIED and refused.
* **`oauth-compat`.** Fresh login and token renewal are unsupported.
* **Cost of supervision.** Not yet published; see [RESEARCH.md](RESEARCH.md#3-what-does-supervision-cost).

## Needed for every release

1. A new version, changed as described in [VERSIONING.md](VERSIONING.md#preparing-a-release), in one
   reviewed commit.
2. Hosted CI on Linux and macOS, a bundle build on each platform and a clean-install report for that
   exact commit.
3. A clear unsigned label on every artifact, as in v0.1.0, or a maintainer decision about signing.

## Still open after v0.1.1

* A dedicated confinement test of the installed package on Linux.
* On macOS arm64: Gatekeeper prompts for a file downloaded with a browser, and a reproducibility check
  from two clones.
* For a pilot, at least one person other than the author completing [WORKFLOW.md](WORKFLOW.md) on
  their own machine and reporting what broke.

One live test each of Claude Code and Codex CLI is
[recorded](../README.md#supported-platforms-and-clients). Neither is enough for a claim of support.
That needs a real session on a disposable account, covering login, token renewal, reads, a hold and
recovery from failure.

## Later, if evidence supports it

* Write protection for the pending store, mock sink, policy and audit log.
* Protecting workspace files such as `.env` and `.git/hooks` on Linux.
* A rule for a vendor's web tools (`WebFetch`, `WebSearch`), which hooks mark but do not gate.
* Better defaults for home-directory toolchains and Git configuration under Landlock.
* Windows, which needs a separate confinement design.

## Not goals

* Replacing a microVM or container for hostile code.
* Detecting prompt injection by reading content.
* Proving that a source caused an action.
* A hosted service, or sending audit data anywhere.
* Delivering approved actions automatically.

The [threat model](../THREAT_MODEL.md#4-explicit-out-of-scope-threats-non-goals) has the full
security list.
