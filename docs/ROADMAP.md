# Roadmap

There are no dates here. An item moves up only when there is evidence for it. TaintLock is at
`0.1.0` in development, with no tags and no published release.

## Works locally today

Checked offline on Linux x86_64 (Ubuntu 24.04, Linux 6.8):

| Capability | How to check it |
| :--- | :--- |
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

## Needed before a `0.2.0-preview.1` tag or a pilot

1. The version change described in [VERSIONING.md](VERSIONING.md), in one reviewed commit.
2. Hosted CI, a bundle build and a clean-install report for that exact commit.
3. A dedicated confinement test of the installed package on Linux.
4. The offline suites repeated on macOS arm64, or macOS left out of the preview.
5. A maintainer decision about signing, or a clear unsigned label on every artifact.
6. For a pilot, at least one person other than the author completing
   [WORKFLOW.md](WORKFLOW.md) on their own machine and reporting what broke.

A live vendor client needs its own verification before any claim of support: a real session on a
disposable account, covering login, token renewal, reads, a hold and recovery from failure.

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
