# A reversible local workflow

This walkthrough supervises real `git` commands in a scratch repository. It needs no account,
model, key or network service. Nothing is pushed anywhere except to a bare repository on your
own disk, and the last step removes everything.

Checked on Linux x86_64 (Ubuntu 24.04, Linux 6.8) and macOS arm64 (27.2.1). See
[platform notes](#platform-notes) for differences.

## 1. Install

You need a checkout in any case, because step 2 copies an example policy from it:

```bash
git clone https://github.com/karank2512/taintlock.git
cd taintlock
export TL_REPO="$PWD"
```

Then install the program in one of two ways. From source, with Rust 1.85+ and a C compiler:

```bash
cargo install --path . --locked     # installs to ~/.cargo/bin
```

Or the unsigned v0.1.1 binary, for Linux x86_64 with glibc 2.39+ or macOS on Apple silicon:

```bash
sh install.sh --version v0.1.1      # installs to ~/.local/bin and runs the demo
export PATH="$HOME/.local/bin:$PATH"
```

This walkthrough works with both. You can also build your own
[preview bundle](../scripts/preview_package/README.md).

```bash
taintlock --version                 # 0.1.2 from source, 0.1.1 from the binary above
```

Check the installation without touching any project:

```bash
taintlock demo
```

## 2. Create a scratch project

Use a directory in your home, not in `/tmp`: the pending store must be outside the temporary
directory.

```bash
mkdir ~/taintlock-try && cd ~/taintlock-try
git init -q project && git init -q --bare project/mock-remote.git
cd project
git config user.name "Example Dev"
git config user.email "dev@example.test"
cp "$TL_REPO/examples/policies/minimal-local-dev.yaml" taintlock.yaml
printf '.taintlock/\nmock-remote.git/\n' > .gitignore
echo "Fictional issue text from a stranger." > issue.md
echo "# Scratch project" > README.md
git add -A && git commit -qm "Start"
git remote add origin mock-remote.git
export GIT_CONFIG_GLOBAL=/dev/null
```

The last line matters on Linux. Landlock does not let the supervised command read your home
directory, and `git` stops if it finds a `~/.gitconfig` it cannot open.

The bare remote is inside the workspace for the same reason: a supervised command cannot reach
a sibling directory.

## 3. Check the policy and the host

```bash
taintlock validate
taintlock doctor
```

`validate` exits non-zero on any policy error. `doctor` reports host prerequisites. It does not
prove that confinement will activate, which the launcher checks before it starts your command.

## 4. Push from a clean session

```bash
taintlock run --enable-shims --non-interactive hold \
  --pending-dir ../pending --mock-sink-dir ../mock-sink -- \
  sh -c 'echo "First edit." >> README.md
         git commit -qam "First edit"
         git push -q origin HEAD'
echo "exit $?"                      # exit 0
git -C mock-remote.git log --oneline --all
```

No untrusted source was observed, so the push really ran, into the local bare repository.

## 5. Push after an untrusted read

```bash
taintlock run --enable-shims --non-interactive hold \
  --pending-dir ../pending --mock-sink-dir ../mock-sink -- \
  sh -c 'taintlock read-file --path issue.md
         echo "Second edit." >> README.md
         git commit -qam "Second edit"
         git push -q origin HEAD'
echo "exit $?"                      # exit 75: held
git -C mock-remote.git log --oneline --all
```

`read-file` records the read as untrusted, which marks the session. The edit and the commit are
kept. The push is refused and saved as a pending record, and the remote has not changed.

`read-file` stands in here for an MCP or HTTP source. If the command had used `cat issue.md`,
TaintLock would have observed nothing and the push would have gone through.

## 6. Review

```bash
taintlock review --pending-store ../pending --audit .taintlock/audit.jsonl --workspace .
```

The four sections say what changed locally, what needs you and why, what happened after
approval, and which evidence is missing. Section 2 names the source, the policy rule and the
exact command. Section 4 prints the commands to approve or refuse, including the ID and hash.

```bash
taintlock review --pending-store ../pending --list       # every item; * = waiting for you
taintlock review --pending-store ../pending --handoff    # redacted summary for a teammate
```

If the review has something to say that the approval status does not cover, an `ATTENTION` block
follows the status line. Without one, there is no such block. Each entry is marked `RECORDED` (an audit
event of the session) or `SIMULATED` (the pending workflow). In `--json` it is the `attention` list:

| `code` | Meaning |
| :--- | :--- |
| `items_waiting` | The item shown needs nobody, but others wait. Names up to ten and the time the first window closes |
| `hook_evidence_invalidated`, `hook_evidence_incomplete` | The hook evidence of the session does not hold. What else the agent did is unknown |
| `gates_closed_refusals` | Refusals behind closed gates, or failed hook evidence, in a session without a recorded hook verdict |
| `mcp_server_stopped` | A tool list changed against its pin, a first pin was refused, a response was too large, or a message was malformed |
| `mcp_unsupervised_refused` | MCP calls refused while the proxy had no usable evaluation record |
| `mcp_unprotected` | An MCP proxy ran with `--allow-unsupervised-no-protection`, so writes were not gated |

The view of one item covers only that item's session. A finding changes neither the status nor the
answer in section 2, which are about approvals only. `--handoff` leaves the `ATTENTION` block out. It
also keeps its own shorter denial summary and list of decisions, so its counts can differ from those of
the local review.

### What `ATTENTION` cannot show

* **A tool call that the vendor never announced.** Without a hook event there is no record, so there is
  no finding. An empty list does not show that nothing else happened.
* **Which unsupervised proxy a finding belongs to.** Every `taintlock mcp-proxy` outside `taintlock run`
  writes under the session ID `mcp-session`, so all of them in one audit log appear as one session.
* **A forged or shortened log.** The chain check covers internal consistency only, not who wrote the log
  or whether its end is missing.

## 7. Decide

Copy the ID and `proposal_sha256` from the review.

```bash
ID=<PENDING_ID>
HASH=<PROPOSAL_SHA256>
taintlock pending show "$ID" --pending-dir ../pending
taintlock pending approve "$ID" --pending-dir ../pending \
  --mock-sink-dir ../mock-sink --proposal-sha256 "$HASH"
taintlock pending sink-list --mock-sink-dir ../mock-sink   # still 0 lines
taintlock pending resume "$ID" --pending-dir ../pending --mock-sink-dir ../mock-sink
taintlock pending sink-list --mock-sink-dir ../mock-sink   # 1 SIMULATED line
```

`approve` records a decision and does nothing else. `resume` checks everything again and
appends one line to the local mock ledger. **Neither runs `git push`.** A second `resume` exits
`3` and appends nothing.

To say no instead, before or after approving but before `resume`:

```bash
taintlock pending refuse "$ID" --pending-dir ../pending
```

If you change the workspace after a hold, `approve` and `resume` exit `7` (`changed`). Refuse
the item or run the task again. The [exit code table](ARCHITECTURE.md#exit-codes) lists the rest.

When you want the real push, inspect the commit and run `git push` yourself, outside TaintLock.

## 8. Verify the audit log

```bash
taintlock audit verify .taintlock/audit.jsonl
```

This checks the hash chain. On its own it cannot detect a truncated tail or a complete
replacement. On Linux the log is inside the writable workspace, so copy the printed head hash
somewhere else if you need to compare later.

You can also ask which recorded decisions a stricter policy would change:

```bash
taintlock replay --trace .taintlock/audit.jsonl --baseline-policy taintlock.yaml \
  --candidate-policy "$TL_REPO/examples/policies/strict-shell-deny.yaml"
```

## 9. Remove everything

```bash
cd ~ && rm -rf ~/taintlock-try
unset GIT_CONFIG_GLOBAL TL_REPO ID HASH
cargo uninstall taintlock           # if you installed from source
rm ~/.local/bin/taintlock           # if you used the root install.sh
```

For a bundle, run `./uninstall.sh` from the extracted directory instead.

If you wrapped an MCP configuration, restore it before you uninstall:

```bash
taintlock mcp-wrap --file .mcp.json --rollback
```

`mcp-wrap` keeps the original as `<file>.taintlock.bak`. In your own projects, also remove
`taintlock.yaml`, `taintlock.lock`, `.taintlock/` and any pending and mock sink directories.
Uninstalling leaves them in place. TaintLock edits no shell startup file or system trust store.

## Using it in your own project

1. Work on a copy or a branch first.
2. Copy an [example policy](../examples/policies/) to the project root as `taintlock.yaml` and
   edit its hosts, `workspace` and MCP entries.
3. Add `.taintlock/` to `.gitignore`.
4. Keep the pending and mock sink directories outside the workspace, outside the temporary
   directory and separate from each other.
5. For MCP `stdio` servers, declare each one under `mcp_servers`, then run
   `taintlock mcp-wrap --file .mcp.json --config taintlock.yaml --lock taintlock.lock`. Entries
   that have only a URL are skipped. The first run asks you to pin the server's tools.
6. Start the command with `taintlock run`. A wrapped server used outside `run` still pins and
   logs reads, and refuses `external_write` and `exec` tools (`-32002`) telling you to start the
   client under `taintlock run` (pass `--allow-unsupervised-no-protection` only if you want no
   write protection). The v0.1.0 binary has neither that refusal nor that option: it lets those
   calls through outside `run`. Both are in v0.1.1.

Live testing with vendor clients is limited to one Claude Code test and one Codex test, both on Linux.
The separate [poisoned-issue example](../examples/poisoned-issue-ollama/README.md) runs its own small agent
against local Ollama, and its current text has been checked offline only. Read the
[limits](../README.md#limits-to-know-before-you-rely-on-it) first.

### Keep your tokens out of the command

`run` passes your shell's variables on. With `--vault` (experimental) the command gets a random session token
in place of each captured credential, and TaintLock puts the real value into matching requests only:

```bash
taintlock run --vault --vault-plan -- true    # which names, and where each can be used; starts nothing
taintlock run --vault -- sh -c 'echo "$GITHUB_TOKEN"'    # prints tlk_phantom_...
```

* Start with [vault-github.yaml](../examples/policies/vault-github.yaml). Without a policy entry, a GitHub
  token can only read the API. For more, give a scope: `--vault-preset github-api-write=OWNER/REPO`, or
  `github-git-basic=OWNER/REPO` for `git` over HTTPS. Many `gh` commands need `github-api-write=*`.
* A `GET` marks the session. Every later use of a credential, reads included, is then asked about or
  refused, as `external_write` says. Expect that for the second request of a `git clone`. Do not solve it
  by trusting a host whose text others can write.
* A model key needs `--vault-tier0-credential NAME` to stay usable after an untrusted read.
* If the start is refused because of a second copy of the value, remove that copy. Move a dotenv file out
  of the workspace and name it with `--vault-env-file`.

[Vault mode](ARCHITECTURE.md#vault-mode-experimental) says what this covers and what it does not.

## Troubleshooting

| Symptom | Cause and fix |
| :--- | :--- |
| `vault error: failed to invoke keychain helper` | The policy vaults a key from the system keychain, as `taintlock init` templates do. Use an example policy with `secrets: []`, or create the keychain entry. |
| `git`: `unknown error occurred while reading the configuration files` | Landlock blocks `~/.gitconfig`. Set `GIT_CONFIG_GLOBAL=/dev/null` and keep the identity in the repository's own config. |
| `Permission denied` for a tool under your home directory | On Linux only system directories, the workspace and the session's temporary directory are accessible. This includes toolchains in `~/.cargo` or `~/.nvm`. Use a system-wide installation. |
| `Could not read from remote repository` for a local remote | The bare repository is outside the workspace. Move it inside for a trial. |
| `--vault cannot protect NAME` | The same value is in another variable or an argument. Capture that variable as well (`--vault-env`) or unset it. |
| HTTP `421` on an intercepted host | The `Host` header or the TLS server name differs from the host of the tunnel. |
| HTTP `502` and `compressed_response_refused` | The server compressed a reply although it was asked not to, and TaintLock cannot search it for your credential. |
| `CONNECT tunnel failed, response 403` | The host is not in `intercept_hosts` or `tunnel_hosts`. |
| HTTP `501` on an intercepted host | WebSocket and other `Upgrade` requests are not supported there. |
| `the pending directory must be outside the session temporary directory` | Choose a directory outside `/tmp` (or `$TMPDIR`) and outside the workspace. |
| The demo reports that its directory must be outside the temporary directory | Pass `--state-dir <DIR>` with a directory under your home. |
| `git push` was not held | Check that you passed `--enable-shims`, that an untrusted read was **observed** (`taintlock review --audit .taintlock/audit.jsonl`), and that the command did not call `/usr/bin/git` directly. |
| Exit `126` instead of `75` | The policy says `deny`, the mode is not `hold`, or the hold could not be saved. The message gives the reason. |
| `approve` exits `5` | The hash is not the one shown for this item. Copy it again from `pending show`. |
| `refusing to overwrite existing` from `init` | Move your policy away, or pass `--force` to replace it. |

## Platform notes

* **Linux x86_64:** filesystem rules use Landlock. TCP connect limits need Linux 6.7+ (ABI v4).
  `run` prints a warning when enforcement is partial and stops if Landlock is unavailable. UDP is
  not blocked. Bundles need at least the glibc version in `BUNDLE-INFO` (2.39 when built on
  Ubuntu 24.04).
* **macOS arm64:** checked on macOS 27.2.1, from source and with a locally built bundle. The
  download of the published v0.1.1 binary was checked on [one GitHub-hosted macOS 15.8.3
  runner](https://github.com/karank2512/taintlock/actions/runs/52998189271/job/164097457477) only. The home-directory and sibling-directory
  restrictions above are Linux behaviour: Seatbelt uses a deny-list for reads.
* **Windows:** not supported.
