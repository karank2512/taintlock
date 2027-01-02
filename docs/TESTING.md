# What the tests cover, and where they run

Hosted CI runs a reviewed list of offline, defensive targets, not the whole suite. This page lists
all 25 integration targets in `tests/`, so that a green check is not read as more than it is. The
list itself is in [ci.yml](../.github/workflows/ci.yml).

Every target uses fictional data, fake keys, loopback servers and temporary directories. No test needs
an account or contacts a model provider.

## In hosted CI

Both jobs run Clippy on the targets below, the unit tests (`--lib`) and a release build. Linux also
checks formatting. The Linux numbers were measured in a local run on Linux x86_64, where `--lib` has 238
tests. **The macOS numbers are expected counts, not results:** they are derived from the conditional
compilation (`#[cfg(...)]`) of the tests and the one explicit skip described below. The macOS job passed
in hosted CI on 30 December 2026 at commit `32e029e`, but its counts were not compared with this table.
`review_attention` and `vault_phantom` were added later and were not part of that run.

| Target | Linux x86_64 | macOS arm64 (expected) | What it checks |
| :--- | :--- | :--- | :--- |
| `launch_preflight` | 4 | 4 | Launch prerequisites |
| `sensitive_paths_reserved` | 4 | 4 | `taint.sensitive_paths` has no effect, as documented |
| `pending_workflow` | 29 | 29 | Simulated holds, approval and resume |
| `policy_schema_and_audit_chain` | 31 | 31 | Policy parsing and the audit chain |
| `hook_adapter_fail_closed` | 72 | 70 | Vendor hook answers, with a script in place of the vendor |
| `shell_deny_a2` | 19 | 19 | `shell_network_write: deny` |
| `demo_comparison` | 8 | 8 | `taintlock demo` |
| `source_tracking_provenance` | 38 | 37 | Source classification and `resource_rules` |
| `review_experience` | 25 | 25 | `taintlock review` and redacted handoffs |
| `review_attention` | 11 | 11 | The `ATTENTION` block, refusal categories and hook verdicts in `taintlock review` |
| `replay_decision` | 70 | 70 | `taintlock replay` and the Python reader |
| `mcp_approval_preview` | 11 | 10 | The approval prompt for MCP writes |
| `late_approval` | 13 | 10 | Approvals that arrive after the caller has gone |
| `schema_and_audit` | 43 | 43 | Configuration schema, lockfile and CLI exit codes |
| `taint_ipc_gate` | 7 | 7 | Session state across the proxy and the supervisor socket |
| `vault_proxy_scrubber` | 10 | 10 | Secret handles, the egress allowlist and output scrubbing |
| `vault_phantom` | 67 | 68 | `taintlock run --vault`: session tokens, bindings, checks before a credential is sent, redaction, and MCP messages searched by the supervisor |
| `hardening_release` | 4 | 4 | Upload limit, refused upgrades and cleanup on `SIGTERM` |

The differences on macOS:

* Two tests in `hook_adapter_fail_closed`, one in `source_tracking_provenance` and three in
  `late_approval` are compiled for Linux only. They use Landlock, `/proc` or the forwarder of compose
  mode.
* `vault_phantom` has one test for Linux only (`/proc`) and two for macOS only: the process list, and a
  dotenv file that Seatbelt denies. **Neither of the two has been run.**
  The test that a large dotenv file costs no extra memory measures the memory on Linux only.
* `mcp_approval_without_terminal_denies_fail_closed` in `mcp_approval_preview` is skipped by name. It
  starts a command without a terminal through `setsid`, which macOS does not ship. **That an MCP write
  is denied without a terminal is therefore not tested on macOS.**

## Not in hosted CI

| Target | Tests | Platform | Why it is left out |
| :--- | :--- | :--- | :--- |
| `demo_same_tool` | 5 | Linux, macOS | `taintlock demo --same-tool`. New in 0.1.1 and not yet added to the hosted list |
| `attack_harness` | 5 | Linux, macOS | Replays attack scenarios. Run it locally with `make harness` |
| `bench_selftest` | 24 | Linux, macOS | Runs scenarios of the exploit benchmark, also with enforcement off |
| `mcp_proxy_rugpull` | 8 | Linux, macOS | Uses a server that turns hostile during a session. **It also holds the only two end-to-end tests of the refusal of writes outside `taintlock run`** |
| `sandbox_pty_reposcan` | 6 | Linux, macOS | Tries to break confinement and scans a hostile repository |
| `compose_bwrap` | 63 | Linux only | Needs `bubblewrap`, `socat`, an AppArmor profile and, for some tests, an installed Claude Code |
| `default_claude_config` | 12 | Linux only | Some tests need an installed Claude Code |

The four after `demo_same_tool` are kept out on purpose: CI runs functional checks, not attack
simulations. The last two fail without their tools instead of skipping, and compile to nothing on
macOS. The benchmark (`bench/run.sh`) and the Python test suites in `scripts/`, `research/` and
`examples/` are not in hosted CI either.

Run the targets nearest to your change by hand, for example:

```bash
cargo test --locked --test mcp_proxy_rugpull -- --test-threads=2
```

## What a green check does not show

* **Confinement.** Several targets start sessions under Landlock or Seatbelt, but none is a dedicated
  confinement test, and none uses an installed package.
* **A vendor client or a live model.** A script stands in for the client. The few live tests were done
  by hand and are in the [README](../README.md#supported-platforms-and-clients).
* **Other systems.** Hosted CI covers one Linux image and one macOS image. The Linux
  job prints kernel information (`uname -a`) and tries to list the enabled Linux security modules
  (`cat /sys/kernel/security/lsm || true`). It does not measure the Landlock ABI version.
* **The bundle and the installers.** Their Python tests are run by hand; see the
  [package notes](../scripts/preview_package/README.md).
